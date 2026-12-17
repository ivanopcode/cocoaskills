"""Phase-split CONNECT relay (:p2 CLI/GUI listener and :p2b login-window listener).

Provides:
  - Strict CONNECT <dns-host>:443 request validation (rejecting IPv4/IPv6
    literals, non-443 ports, and plain HTTP methods).
  - :p2 listener supporting capability Basic auth (407 Proxy-Authenticate on
    missing/invalid auth) for CLI mode and OS-API peer-UID verification for
    GUI mode, routing blocked_hosts -> 403, allowed_hosts -> TLS 1.2+ broker
    with zone-echo verification + fragmented TLS ClientHello SNI/ECH check,
    and unlisted_hosts -> refuse (403) or SSRF-guarded upstream forwarding
    with zero corporate credentials.
  - :p2b bounded-TTL login-window listener restricted strictly to
    login_allowed_hosts[] and authenticated exclusively by OS-kernel
    child-PID-tree + current-UID socket verification (Linux NETLINK_SOCK_DIAG
    + /proc/<pid>/fd, macOS libproc proc_listchildpids + proc_pidfdinfo,
    Windows GetExtendedTcpTable; fails closed if unavailable).
  - Reusable OS-API loopback peer-UID lookup helper for desktop GUI callers.
  - Active revocation closing all open tunnels cleanly.
"""
from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable, Iterable, Sequence
import contextlib
import ctypes
from dataclasses import dataclass, field
import errno
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
from typing import Any, Literal
import unicodedata
import urllib.parse

from . import gateway_auth, gateway_config, gateway_keychain
from .gateway_config import host_matches_rule
from .gateway_proxy import (
    DEFAULT_EPOCH_POLL_INTERVAL,
    EpochPin,
    GatewayProxyError,
    GatewayRevokedError,
    TokenProvider,
    _is_revocation_error_code,
    _provider_is_revoked,
    _subscribe_revocation,
    build_ssl_context,
)


MAX_CONNECT_HEADER_BYTES = 16_384
MAX_CLIENT_HELLO_BYTES = 16_384
DEFAULT_CLIENT_HELLO_TIMEOUT = 10.0
DEFAULT_CONNECT_HEADER_TIMEOUT = 15.0
DEFAULT_UPSTREAM_DIAL_TIMEOUT = 15.0
DEFAULT_LOGIN_TTL_SECONDS = 300.0

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALL_DIGITS_RE = re.compile(r"^[0-9]+$")
_HEX_LITERAL_RE = re.compile(r"^0x[0-9a-f]+$")
_TCHAR_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_VERSION_RE = re.compile(rb"^HTTP/1\.[01]$")

_SSRF_BLOCKED_V4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_SSRF_BLOCKED_V6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

# Type alias for injectable DNS resolver: (host, port) -> list[ip_string]
DnsResolver = Callable[[str, int], Awaitable[list[str]]]
PeerVerifier = Callable[[int, int], bool]


class ConnectRelayError(RuntimeError):
    """Typed refusal raised by the CONNECT relay."""

    def __init__(self, code: str, *, status: int = 403) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class BrowserProxyUnsupportedError(ConnectRelayError):
    """Fail-closed error when OS peer socket inspection is unavailable."""

    def __init__(self, code: str = "gateway_browser_proxy_unsupported") -> None:
        super().__init__(code, status=503)


def parse_connect_target(raw_target: str) -> tuple[str, int]:
    """Validate strict ``<dns-host>:443`` CONNECT authority target.

    Rejects IPv4/IPv6 literals, non-443 ports, single-label/malformed hosts,
    schemes, paths, and userinfo.
    """
    if not raw_target or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in raw_target):
        raise ConnectRelayError("gateway_connect_target_invalid", status=400)
    if "[" in raw_target or "]" in raw_target:
        raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)
    if any(ch in raw_target for ch in ("/", "@", "?", "#")):
        raise ConnectRelayError("gateway_connect_target_invalid", status=400)

    host_raw, sep, port_str = raw_target.partition(":")
    if not sep or ":" in port_str:
        # Missing port or raw IPv6 address with multiple colons.
        if ":" in port_str:
            raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)
        raise ConnectRelayError("gateway_connect_target_invalid", status=400)

    if port_str != "443":
        raise ConnectRelayError("gateway_connect_port_forbidden", status=403)

    host = host_raw.lower()
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        raise ConnectRelayError("gateway_connect_target_invalid", status=400)

    # Reject IP literals explicitly before label checks.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)

    labels = host.split(".")
    # Require multi-label DNS name (blocks bare integers, hex IPs, and 'localhost').
    if len(labels) < 2:
        raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)
    for label in labels:
        if not _DNS_LABEL_RE.fullmatch(label):
            raise ConnectRelayError("gateway_connect_target_invalid", status=400)
    # RFC 3696: TLD must not be all-numeric (also blocks dotted/octal IPv4 forms)
    # and must not be a hex literal.
    if _ALL_DIGITS_RE.fullmatch(labels[-1]) or _HEX_LITERAL_RE.fullmatch(labels[-1]):
        raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)
    if all(
        _ALL_DIGITS_RE.fullmatch(lbl) or _HEX_LITERAL_RE.fullmatch(lbl)
        for lbl in labels
    ):
        raise ConnectRelayError("gateway_connect_ip_literal_forbidden", status=403)

    return host, 443


def host_matches_any(
    host: str,
    rules: Iterable[str],
    *,
    allow_punycode_wildcard: bool = True,
) -> bool:
    return any(
        host_matches_rule(host, r, allow_punycode_wildcard=allow_punycode_wildcard)
        for r in rules
    )


def is_ssrf_blocked_ip(ip_value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if ``ip_value`` falls in any loopback/link-local/private/SSRF range."""
    try:
        addr = ipaddress.ip_address(ip_value) if isinstance(ip_value, str) else ip_value
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None and is_ssrf_blocked_ip(addr.ipv4_mapped):
            return True
        if addr.sixtofour is not None and is_ssrf_blocked_ip(addr.sixtofour):
            return True
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            if is_ssrf_blocked_ip(server_ip) or is_ssrf_blocked_ip(client_ip):
                return True
        if (
            addr.is_loopback
            or addr.is_link_local
            or addr.is_private
            or addr.is_unspecified
            or addr.is_multicast
            or addr.is_reserved
        ):
            return True
        return any(addr in net for net in _SSRF_BLOCKED_V6_NETWORKS)

    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_private
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    ):
        return True
    return any(addr in net for net in _SSRF_BLOCKED_V4_NETWORKS)


def is_ssrf_blocked_hostname(host: str) -> bool:
    h = host.lower().strip().rstrip(".")
    if not h or h == "localhost" or h.endswith(".localhost") or h.endswith(".local"):
        return True
    if gateway_config._is_ip_or_numeric_host(h):
        return True
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# TLS ClientHello parser & SNI / ECH verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClientHelloInfo:
    """Parsed metadata extracted from a TLS ClientHello handshake message."""

    sni: str | None
    has_ech: bool
    ech_type: int | None


def parse_tls_client_hello(body: bytes) -> ClientHelloInfo:
    """Parse a TLS ClientHello body (bytes after the 4-byte handshake header).

    Extracts SNI (0x0000) and validates ECH (0xFE0D) framing so GREASE ECH
    (valid outer ECH with matching outer SNI) can pass while real ECH
    mismatches, inner ECH (type=1), or malformed records are refused.
    """
    n = len(body)
    # Minimum: 2 (version) + 32 (random) + 1 (sid len) + 2 (cs len) + 1 (comp len) = 38
    if n < 38:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)
    client_major, client_minor = body[0], body[1]
    if client_major != 0x03 or client_minor > 0x04:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)

    pos = 34  # skip version (2) + random (32)
    sid_len = body[pos]
    pos += 1
    if pos + sid_len + 2 > n:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)
    pos += sid_len

    cs_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if cs_len < 2 or cs_len % 2 != 0 or pos + cs_len + 1 > n:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)
    pos += cs_len

    comp_len = body[pos]
    pos += 1
    if comp_len < 1 or pos + comp_len > n:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)
    pos += comp_len

    if pos == n:
        return ClientHelloInfo(sni=None, has_ech=False, ech_type=None)
    if pos + 2 > n:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)

    ext_total_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if pos + ext_total_len != n:
        raise ConnectRelayError("gateway_non_tls_refused", status=403)

    sni: str | None = None
    seen_sni_ext = False
    has_ech = False
    ech_type: int | None = None

    while pos < n:
        if pos + 4 > n:
            raise ConnectRelayError("gateway_non_tls_refused", status=403)
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > n:
            raise ConnectRelayError("gateway_non_tls_refused", status=403)
        ext_data = body[pos : pos + ext_len]
        pos += ext_len

        if ext_type == 0x0000:  # server_name (SNI)
            if seen_sni_ext:
                raise ConnectRelayError("gateway_sni_invalid", status=403)
            seen_sni_ext = True
            if ext_len < 2:
                raise ConnectRelayError("gateway_sni_invalid", status=403)
            list_len = int.from_bytes(ext_data[0:2], "big")
            if list_len + 2 != ext_len:
                raise ConnectRelayError("gateway_sni_invalid", status=403)
            epos = 2
            while epos < ext_len:
                if epos + 3 > ext_len:
                    raise ConnectRelayError("gateway_sni_invalid", status=403)
                name_type = ext_data[epos]
                name_len = int.from_bytes(ext_data[epos + 1 : epos + 3], "big")
                epos += 3
                if epos + name_len > ext_len:
                    raise ConnectRelayError("gateway_sni_invalid", status=403)
                name_bytes = ext_data[epos : epos + name_len]
                epos += name_len
                if name_type == 0x00:  # host_name
                    if sni is not None or name_len == 0:
                        raise ConnectRelayError("gateway_sni_invalid", status=403)
                    try:
                        sni = name_bytes.decode("ascii").lower()
                    except UnicodeDecodeError as exc:
                        raise ConnectRelayError("gateway_sni_invalid", status=403) from exc

        elif ext_type == 0xFE0D:  # encrypted_client_hello (ECH)
            if has_ech or ext_len < 1:
                raise ConnectRelayError("gateway_ech_mismatch", status=403)
            has_ech = True
            ech_type = ext_data[0]
            if ech_type == 1:
                # Inner ECHClientHello must never appear unencrypted on the wire.
                raise ConnectRelayError("gateway_ech_mismatch", status=403)
            if ech_type != 0:
                raise ConnectRelayError("gateway_ech_mismatch", status=403)
            # Outer ECHClientHello wire layout:
            # uint8 type(0) + HpkeSymmetricCipherSuite(4) + uint8 config_id +
            # opaque enc<0..2^16-1> + opaque payload<1..2^16-1>
            if ext_len < 10:
                raise ConnectRelayError("gateway_ech_mismatch", status=403)
            enc_len = int.from_bytes(ext_data[6:8], "big")
            epos = 8 + enc_len
            if epos + 2 > ext_len:
                raise ConnectRelayError("gateway_ech_mismatch", status=403)
            payload_len = int.from_bytes(ext_data[epos : epos + 2], "big")
            if payload_len < 1 or epos + 2 + payload_len != ext_len:
                raise ConnectRelayError("gateway_ech_mismatch", status=403)

    return ClientHelloInfo(sni=sni, has_ech=has_ech, ech_type=ech_type)


async def _read_exact_with_deadline(
    reader: asyncio.StreamReader,
    count: int,
    deadline: float,
) -> bytes:
    loop = asyncio.get_running_loop()
    remaining = deadline - loop.time()
    if remaining <= 0:
        raise ConnectRelayError("gateway_client_hello_timeout", status=408)
    try:
        return await asyncio.wait_for(reader.readexactly(count), timeout=remaining)
    except asyncio.TimeoutError as exc:
        raise ConnectRelayError("gateway_client_hello_timeout", status=408) from exc
    except asyncio.IncompleteReadError as exc:
        raise ConnectRelayError("gateway_non_tls_refused", status=403) from exc


async def peek_client_hello(
    reader: asyncio.StreamReader,
    expected_host: str,
    *,
    max_bytes: int = MAX_CLIENT_HELLO_BYTES,
    timeout: float = DEFAULT_CLIENT_HELLO_TIMEOUT,
    reject_ech: bool = False,
) -> tuple[bytes, ClientHelloInfo]:
    """Accumulate fragmented TLS ClientHello, verify SNI/ECH, return ``(raw_bytes, info)``."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    peeked_raw = bytearray()
    handshake_buf = bytearray()
    target_hs_total: int | None = None

    while True:
        if len(peeked_raw) + 5 > max_bytes:
            raise ConnectRelayError("gateway_client_hello_too_large", status=403)
        rec_hdr = await _read_exact_with_deadline(reader, 5, deadline)
        peeked_raw.extend(rec_hdr)

        content_type = rec_hdr[0]
        rec_major = rec_hdr[1]
        rec_minor = rec_hdr[2]
        rec_len = int.from_bytes(rec_hdr[3:5], "big")

        if content_type != 0x16 or rec_major != 0x03 or rec_minor > 0x04:
            raise ConnectRelayError("gateway_non_tls_refused", status=403)
        if rec_len < 1 or rec_len > max_bytes:
            raise ConnectRelayError("gateway_non_tls_refused", status=403)
        if len(peeked_raw) + rec_len > max_bytes:
            raise ConnectRelayError("gateway_client_hello_too_large", status=403)

        rec_payload = await _read_exact_with_deadline(reader, rec_len, deadline)
        peeked_raw.extend(rec_payload)
        handshake_buf.extend(rec_payload)

        if target_hs_total is None and len(handshake_buf) >= 4:
            hs_type = handshake_buf[0]
            if hs_type != 0x01:  # HandshakeType.client_hello
                raise ConnectRelayError("gateway_non_tls_refused", status=403)
            hs_len = int.from_bytes(handshake_buf[1:4], "big")
            target_hs_total = 4 + hs_len
            if target_hs_total > max_bytes:
                raise ConnectRelayError("gateway_client_hello_too_large", status=403)

        if target_hs_total is not None and len(handshake_buf) >= target_hs_total:
            break

    ch_body = bytes(handshake_buf[4:target_hs_total])
    info = parse_tls_client_hello(ch_body)
    if reject_ech and info.has_ech:
        raise ConnectRelayError("gateway_ech_mismatch", status=403)
    if info.sni is None:
        raise ConnectRelayError("gateway_sni_missing", status=403)
    if info.sni.lower() != expected_host.lower():
        if info.has_ech:
            raise ConnectRelayError("gateway_ech_mismatch", status=403)
        raise ConnectRelayError("gateway_sni_mismatch", status=403)
    return bytes(peeked_raw), info


async def peek_and_verify_client_hello(
    reader: asyncio.StreamReader,
    expected_host: str,
    *,
    max_bytes: int = MAX_CLIENT_HELLO_BYTES,
    timeout: float = DEFAULT_CLIENT_HELLO_TIMEOUT,
) -> bytes:
    """Accumulate fragmented TLS ClientHello (<=16 KiB / 10s), verify SNI/ECH, return raw bytes.

    The returned raw bytes are byte-for-byte identical to the client wire stream
    and must be forwarded verbatim to the upstream tunnel.
    """
    raw, _info = await peek_client_hello(
        reader, expected_host, max_bytes=max_bytes, timeout=timeout
    )
    return raw


# ---------------------------------------------------------------------------
# Cross-platform OS-API loopback peer-UID & child-tree PID verification
# ---------------------------------------------------------------------------


_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_NLM_F_REQUEST = 1
_NLMSG_ERROR = 2
_TCP_TIME_WAIT = 6
_PROCFS_TIME_WAIT = "06"
_WIN_MIB_TCP_STATE_TIME_WAIT = 11


def _linux_lookup_tcp_netlink(peer_port: int, local_port: int) -> tuple[int, int] | None:
    """Query Linux NETLINK_SOCK_DIAG for loopback TCP socket (uid, inode).

    ``TIME_WAIT`` sockets and sockets with inode ``0`` (no owning file) are ignored.
    """
    af_netlink = getattr(socket, "AF_NETLINK", None)
    if af_netlink is None:
        raise OSError("AF_NETLINK unavailable")
    nl = socket.socket(af_netlink, socket.SOCK_DGRAM, _NETLINK_SOCK_DIAG)
    try:
        nl.settimeout(2.0)
        loopback_v4 = socket.inet_aton("127.0.0.1") + b"\x00" * 12
        # inet_diag_sockid: sport(be16), dport(be16), src(16B), dst(16B), iface(u32), cookie(2*u32)
        sockid = (
            struct.pack("!HH", peer_port, local_port)
            + loopback_v4
            + loopback_v4
            + struct.pack("=I2I", 0, 0xFFFFFFFF, 0xFFFFFFFF)
        )
        # inet_diag_req_v2: family(u8), protocol(u8), ext(u8), pad(u8), states(u32), id(48B)
        states_mask = 0xFFFFFFFF & ~(1 << _TCP_TIME_WAIT)
        req_v2 = struct.pack("=BBBBI", socket.AF_INET, socket.IPPROTO_TCP, 0, 0, states_mask) + sockid
        # nlmsghdr: len(u32), type(u16), flags(u16), seq(u32), pid(u32)
        nlhdr = struct.pack("=IHHII", 16 + len(req_v2), _SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST, 1, 0)
        nl.send(nlhdr + req_v2)
        resp = nl.recv(65_536)
    finally:
        nl.close()

    if len(resp) < 16:
        return None
    rlen, rtype, _rflags, _rseq, _rpid = struct.unpack_from("=IHHII", resp, 0)
    if rtype == _NLMSG_ERROR or rtype != _SOCK_DIAG_BY_FAMILY:
        return None
    # inet_diag_msg: family(1)+state(1)+timer(1)+retrans(1)+sockid(48)+expires(4)+rqueue(4)+wqueue(4)+uid(4)+inode(4) = 72B
    if rlen < 16 + 72 or len(resp) < 16 + 72:
        return None
    if resp[16 + 1] == _TCP_TIME_WAIT:
        return None
    uid, inode = struct.unpack_from("=II", resp, 16 + 4 + 48 + 12)
    if inode == 0:
        return None
    return int(uid), int(inode)


def _linux_lookup_tcp_procfs(peer_port: int, local_port: int) -> tuple[int, int] | None:
    """Fallback lookup of loopback TCP (uid, inode) via /proc/net/tcp.

    Raises ``BrowserProxyUnsupportedError`` (503) when ``/proc/net/tcp`` is not
    readable (e.g. ``hidepid``/LSM restrictions) so callers fail closed cleanly.
    ``TIME_WAIT`` rows and rows with inode ``0`` are ignored.
    """
    loopback_host_order = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
    want_local = f"{loopback_host_order:08X}:{peer_port:04X}"
    want_rem = f"{loopback_host_order:08X}:{local_port:04X}"
    try:
        text = Path("/proc/net/tcp").read_text(encoding="ascii", errors="replace")
    except PermissionError as exc:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported") from exc
    except OSError:
        return None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        if parts[1].upper() == want_local and parts[2].upper() == want_rem:
            if parts[3].upper() == _PROCFS_TIME_WAIT:
                continue
            try:
                uid, inode = int(parts[7]), int(parts[9])
            except ValueError:
                return None
            if inode == 0:
                continue
            return uid, inode
    return None


def _linux_lookup_loopback_uid_inode(peer_port: int, local_port: int) -> tuple[int, int] | None:
    netlink_ok = False
    try:
        res = _linux_lookup_tcp_netlink(peer_port, local_port)
        netlink_ok = True
        if res is not None:
            return res
    except OSError:
        pass
    proc_res = _linux_lookup_tcp_procfs(peer_port, local_port)
    if proc_res is not None:
        return proc_res
    if not netlink_ok and not Path("/proc/net/tcp").exists():
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    return None


def _linux_proc_uid(pid: int) -> int | None:
    try:
        status_text = (Path("/proc") / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 3:
                try:
                    real_uid = int(parts[1])
                    eff_uid = int(parts[2])
                    return real_uid if real_uid == eff_uid else None
                except ValueError:
                    return None
    return None


def _linux_collect_child_tree(root_pid: int, expected_uid: int) -> set[int]:
    """Collect ``{root_pid}`` and all live descendant PIDs owned by ``expected_uid``."""
    if root_pid <= 0:
        return set()
    if _linux_proc_uid(root_pid) != expected_uid:
        return set()

    tree: set[int] = {root_pid}
    # Fast path: /proc/<pid>/task/*/children BFS
    queue: list[int] = [root_pid]
    used_task_children = False
    while queue:
        cur = queue.pop()
        task_dir = Path("/proc") / str(cur) / "task"
        try:
            tids = list(task_dir.iterdir())
        except OSError:
            continue
        for tid_entry in tids:
            children_file = tid_entry / "children"
            try:
                raw = children_file.read_text(encoding="ascii")
                used_task_children = True
            except OSError:
                continue
            for tok in raw.split():
                try:
                    cpid = int(tok)
                except ValueError:
                    continue
                if cpid > 0 and cpid not in tree and _linux_proc_uid(cpid) == expected_uid:
                    tree.add(cpid)
                    queue.append(cpid)

    # Supplemental / fallback scan via /proc/<pid>/stat PPID table if task/*/children
    # was unavailable or missed a newly forked thread-group child.
    if not used_task_children:
        children_by_ppid: dict[int, list[int]] = {}
        try:
            proc_entries = list(Path("/proc").iterdir())
        except OSError:
            return tree
        for entry in proc_entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                stat_raw = (entry / "stat").read_bytes()
                after_comm = stat_raw.rpartition(b")")[2].split()
                ppid = int(after_comm[1])
            except (OSError, IndexError, ValueError):
                continue
            children_by_ppid.setdefault(ppid, []).append(pid)

        q2 = list(tree)
        while q2:
            cur = q2.pop()
            for cpid in children_by_ppid.get(cur, ()):
                if cpid not in tree and _linux_proc_uid(cpid) == expected_uid:
                    tree.add(cpid)
                    q2.append(cpid)

    return tree


def _linux_pid_owns_inode(pid: int, inode: int) -> bool:
    target = f"socket:[{inode}]"
    fd_dir = Path("/proc") / str(pid) / "fd"
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return False
    for name in names:
        try:
            if os.readlink(fd_dir / name) == target:
                return True
        except OSError:
            # Expected when the fd closes concurrently (e.g. listdir's own fd).
            continue
    return False


# ---------------------------------------------------------------------------
# macOS (Darwin) kernel socket tables and process trees
# ---------------------------------------------------------------------------

# Record kinds inside net.inet.tcp.pcblist_n (bsd/netinet/in_pcb.h).
_XSO_SOCKET = 0x001
_XSO_INPCB = 0x010
# struct xinpgen: xig_len(4) + xig_count(4) + xig_gen(8) + xig_sogen(8).
_XINPGEN_LEN = 24
_INP_IPV4 = 0x1
# struct xinpcb_n (#pragma pack(4)): xi_len 0, xi_kind 4, xi_inpp 8, inp_fport 16,
# inp_lport 18, inp_ppcb 20, inp_gencnt 28, inp_flags 36, inp_flow 40, inp_vflag 44,
# inp_ip_ttl 45, inp_ip_p 46, inp_dependfaddr 48..64, inp_dependladdr 64..80.
# IPv4 addresses sit in the last 4 bytes of each 16-byte in_addr_4in6 union.
_XINPCB_N_MIN_LEN = 80
_XINPCB_N_INPP_OFF = 8
_XINPCB_N_PORTS_OFF = 16
_XINPCB_N_VFLAG_OFF = 44
_XINPCB_N_FADDR4_OFF = 60
_XINPCB_N_LADDR4_OFF = 76
# struct xsocket_n (#pragma pack(4)): xso_len 0, xso_kind 4, xso_so 8, so_type 16,
# so_options 20, so_linger 24, so_state 26, so_pcb 28, xso_protocol 36, xso_family 40,
# so_qlen 44, so_incqlen 46, so_qlimit 48, so_timeo 50, so_error 52, so_pgid 56,
# so_oobmark 60, so_uid 64.
_XSOCKET_N_MIN_LEN = 68
_XSOCKET_N_PCB_OFF = 28
_XSOCKET_N_UID_OFF = 64

# sysctlbyname-style callable: (buffer_or_None, size_in_out) -> (rc, errno).
DarwinSysctlCall = Callable[[Any, Any], tuple[int, int]]


def _parse_darwin_pcblist_n(data: bytes, peer_port: int, local_port: int) -> int | None:
    """Return the owning ``so_uid`` of the loopback TCP socket in a pcblist_n dump.

    The kernel emits, per PCB, an ``XSO_INPCB`` record FIRST, followed by its
    ``XSO_SOCKET`` record (then sockbufs/stats/tcpcb). The 4-tuple is matched on
    ``XSO_INPCB``; the uid is only accepted from the immediately associated
    ``XSO_SOCKET`` whose ``so_pcb`` equals the matched ``xi_inpp``. The trailing
    ``struct xinpgen`` (24 bytes, whose second word is a count, not a kind) ends
    the walk.
    """
    loopback_bytes = socket.inet_aton("127.0.0.1")
    want_lport = socket.htons(peer_port)
    want_fport = socket.htons(local_port)
    return _darwin_pcblist_n_uid(
        data,
        lambda lport, fport, laddr, faddr: (
            lport == want_lport
            and fport == want_fport
            and laddr == loopback_bytes
            and faddr == loopback_bytes
        ),
    )


def _parse_darwin_pcblist_n_listener(data: bytes, port: int) -> int | None:
    """Return the owning ``so_uid`` of the IPv4 TCP listener on ``port``.

    A listener has no foreign endpoint: its foreign port is zero and its
    foreign address is ``0.0.0.0``. It may be bound to ``127.0.0.1`` or to
    ``0.0.0.0``, and both accept loopback connections.
    """
    loopback_bytes = socket.inet_aton("127.0.0.1")
    any_bytes = bytes(4)
    want_lport = socket.htons(port)
    return _darwin_pcblist_n_uid(
        data,
        lambda lport, fport, laddr, faddr: (
            lport == want_lport
            and fport == 0
            and faddr == any_bytes
            and laddr in (loopback_bytes, any_bytes)
        ),
    )


def _darwin_pcblist_n_uid(
    data: bytes,
    matches: Callable[[int, int, bytes, bytes], bool],
) -> int | None:
    """Walk a pcblist_n dump and return the ``so_uid`` of the first matching IPv4 PCB.

    ``matches`` receives the network-order local and foreign ports and the
    local and foreign IPv4 addresses of each ``XSO_INPCB`` record.
    """
    if len(data) < _XINPGEN_LEN:
        return None
    xig_len = struct.unpack_from("=I", data, 0)[0]
    if xig_len < _XINPGEN_LEN or xig_len > len(data):
        return None
    offset = (xig_len + 7) & ~7

    matched_inpp: int | None = None
    data_len = len(data)
    while offset + 8 <= data_len:
        rec_len, rec_kind = struct.unpack_from("=II", data, offset)
        if rec_len <= _XINPGEN_LEN or offset + rec_len > data_len:
            break
        if rec_kind == _XSO_INPCB:
            matched_inpp = None
            if rec_len >= _XINPCB_N_MIN_LEN:
                inpp = struct.unpack_from("=Q", data, offset + _XINPCB_N_INPP_OFF)[0]
                fport, lport = struct.unpack_from("=HH", data, offset + _XINPCB_N_PORTS_OFF)
                vflag = data[offset + _XINPCB_N_VFLAG_OFF]
                faddr = data[offset + _XINPCB_N_FADDR4_OFF : offset + _XINPCB_N_FADDR4_OFF + 4]
                laddr = data[offset + _XINPCB_N_LADDR4_OFF : offset + _XINPCB_N_LADDR4_OFF + 4]
                if (vflag & _INP_IPV4) != 0 and matches(lport, fport, laddr, faddr):
                    matched_inpp = int(inpp)
        elif rec_kind == _XSO_SOCKET:
            if matched_inpp is not None:
                if rec_len >= _XSOCKET_N_MIN_LEN:
                    so_pcb = struct.unpack_from("=Q", data, offset + _XSOCKET_N_PCB_OFF)[0]
                    if int(so_pcb) == matched_inpp:
                        return int(struct.unpack_from("=I", data, offset + _XSOCKET_N_UID_OFF)[0])
                matched_inpp = None
        offset += (rec_len + 7) & ~7
    return None


def _darwin_default_sysctl_call() -> DarwinSysctlCall:
    libc = ctypes.CDLL(None, use_errno=True)
    sysctlbyname = libc.sysctlbyname
    sysctlbyname.argtypes = [
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    sysctlbyname.restype = ctypes.c_int

    def _call(buf: Any, size: Any) -> tuple[int, int]:
        ctypes.set_errno(0)
        rc = int(sysctlbyname(b"net.inet.tcp.pcblist_n", buf, ctypes.byref(size), None, 0))
        return rc, ctypes.get_errno()

    return _call


def _darwin_fetch_pcblist_n(sysctl_call: DarwinSysctlCall | None = None) -> bytes:
    """Fetch ``net.inet.tcp.pcblist_n``, retrying once when the table grew (``ENOMEM``)."""
    call = sysctl_call if sysctl_call is not None else _darwin_default_sysctl_call()
    for attempt in range(2):
        size = ctypes.c_size_t(0)
        rc, _err = call(None, size)
        if rc != 0 or size.value < _XINPGEN_LEN:
            raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
        # Allocate extra room for sockets created between the two calls.
        buf_len = size.value + 65_536
        buf = ctypes.create_string_buffer(buf_len)
        actual_size = ctypes.c_size_t(buf_len)
        rc, err = call(buf, actual_size)
        if rc == 0:
            return buf.raw[: min(actual_size.value, buf_len)]
        if err == errno.ENOMEM and attempt == 0:
            continue
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")


def _darwin_lookup_peer_uid(
    peer_port: int,
    local_port: int,
    *,
    sysctl_call: DarwinSysctlCall | None = None,
) -> int | None:
    """Lookup peer UID for loopback TCP connection via Darwin net.inet.tcp.pcblist_n."""
    data = _darwin_fetch_pcblist_n(sysctl_call)
    uid = _parse_darwin_pcblist_n(data, peer_port, local_port)
    if uid is None and sysctl_call is None and _darwin_current_user_holds_tcp_socket(
        _darwin_tcp_matcher(peer_port, local_port, listener=False)
    ):
        return os.geteuid()
    return uid


def _darwin_lookup_listener_uid(
    port: int,
    *,
    sysctl_call: DarwinSysctlCall | None = None,
) -> int | None:
    """Lookup the owning UID of the IPv4 TCP listener on ``port``.

    pcblist_n answers first; on the real system a listener it does not report
    is looked up among the current user's processes.
    """
    uid = _parse_darwin_pcblist_n_listener(_darwin_fetch_pcblist_n(sysctl_call), port)
    if uid is None and sysctl_call is None and _darwin_current_user_holds_tcp_socket(
        _darwin_tcp_matcher(port, 0, listener=True)
    ):
        return os.geteuid()
    return uid


def _darwin_bind_libproc(libproc: Any) -> None:
    """Declare explicit libproc prototypes (``pid_t``/``int`` + ``void *`` buffers)."""
    libproc.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    libproc.proc_pidinfo.restype = ctypes.c_int
    libproc.proc_listchildpids.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    libproc.proc_listchildpids.restype = ctypes.c_int
    libproc.proc_pidfdinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    libproc.proc_pidfdinfo.restype = ctypes.c_int
    libproc.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
    libproc.proc_listpids.restype = ctypes.c_int


def _darwin_list_child_pids(libproc: Any, pid: int) -> list[int]:
    """Return direct child PIDs of ``pid`` via ``proc_listchildpids``.

    ``proc_listchildpids`` returns a PID COUNT (not a byte count) both for the
    sizing call and the fill call, so the fill is iterated over
    ``range(min(got, count))``.
    """
    fn = libproc.proc_listchildpids
    needed = int(fn(pid, None, 0))
    if needed <= 0:
        return []
    count = max(needed + 16, 64)
    arr = (ctypes.c_int32 * count)()
    got = int(fn(pid, arr, ctypes.sizeof(arr)))
    if got <= 0:
        return []
    out: list[int] = []
    for i in range(min(got, count)):
        cpid = int(arr[i])
        if cpid > 0:
            out.append(cpid)
    return out


_PROC_UID_ONLY = 4
_DARWIN_LOOPBACK_U32: int = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
DarwinTcpMatch = Callable[[int, int, int, int], bool]


def _darwin_tcp_matcher(peer_port: int, local_port: int, *, listener: bool) -> DarwinTcpMatch:
    """Match an IPv4 TCP ``in_sockinfo`` by network-order ports and addresses.

    The connection form accepts the loopback socket whose local port is
    ``peer_port`` and whose foreign port is ``local_port``. The listener form
    accepts the socket listening on ``peer_port``: foreign port zero, foreign
    address ``0.0.0.0``, bound to ``127.0.0.1`` or ``0.0.0.0``.
    """
    want_lport = socket.htons(peer_port)
    if listener:
        return lambda lport, fport, laddr, faddr: (
            lport == want_lport and fport == 0 and faddr == 0 and laddr in (_DARWIN_LOOPBACK_U32, 0)
        )
    want_fport = socket.htons(local_port)
    return lambda lport, fport, laddr, faddr: (
        lport == want_lport
        and fport == want_fport
        and laddr == _DARWIN_LOOPBACK_U32
        and faddr == _DARWIN_LOOPBACK_U32
    )


def _darwin_pid_has_tcp_socket(libproc: Any, pid: int, matches: DarwinTcpMatch) -> bool:
    """Report whether ``pid`` holds an IPv4 TCP socket accepted by ``matches``."""
    # PROC_PIDLISTFDS = 1 (8B/fd), PROC_PIDFDSOCKETINFO = 3 (792B)
    fd_bytes = int(libproc.proc_pidinfo(pid, 1, 0, None, 0))
    if fd_bytes <= 0:
        return False
    fd_buf = ctypes.create_string_buffer(fd_bytes + 512)
    actual_fd_bytes = int(libproc.proc_pidinfo(pid, 1, 0, fd_buf, len(fd_buf)))
    if actual_fd_bytes <= 0:
        return False
    actual_fd_bytes = min(actual_fd_bytes, len(fd_buf))
    for off in range(0, actual_fd_bytes - 7, 8):
        fd_num, fd_type = struct.unpack_from("=iI", fd_buf.raw, off)
        if fd_type != 2:  # PROX_FDTYPE_SOCKET
            continue
        sbuf = ctypes.create_string_buffer(792)
        sn = int(libproc.proc_pidfdinfo(pid, fd_num, 3, sbuf, len(sbuf)))
        if sn < 792:
            continue
        # struct socket_fdinfo: struct proc_fileinfo pfi (24B) + struct socket_info psi
        # Inside psi (offset 24): soi_stat(136B) + soi_so(8) + soi_pcb(8) + soi_type(4) +
        # soi_protocol(4) + soi_family(4) + soi_options(2) + soi_linger(2) + soi_state(2) +
        # soi_qlen(2) + soi_incqlen(2) + soi_qlimit(2) + soi_timeo(2) + soi_error(2) +
        # soi_oobmark(4) + soi_rcv(24) + soi_snd(24) + soi_kind(4) + pad(4) + soi_proto
        soi_family = struct.unpack_from("=i", sbuf.raw, 24 + 160)[0]
        soi_kind = struct.unpack_from("=i", sbuf.raw, 24 + 232)[0]
        if soi_family != socket.AF_INET or soi_kind != 2:  # SOCKINFO_TCP
            continue
        # in_sockinfo starts at offset 24 + 240 = 264:
        # insi_fport(4), insi_lport(4), insi_gencnt(8), insi_flags(4), insi_flow(4),
        # insi_vflag(1), insi_ip_ttl(1), rfu(4 -> aligned at +28), insi_faddr(16 at +32),
        # insi_laddr(16 at +48)
        fport, lport = struct.unpack_from("=ii", sbuf.raw, 264)
        faddr_u32 = struct.unpack_from("=I", sbuf.raw, 264 + 32 + 12)[0]
        laddr_u32 = struct.unpack_from("=I", sbuf.raw, 264 + 48 + 12)[0]
        if matches(lport & 0xFFFF, fport & 0xFFFF, laddr_u32, faddr_u32):
            return True
    return False


def _darwin_load_libproc() -> Any:
    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    except OSError as exc:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported") from exc
    _darwin_bind_libproc(libproc)
    return libproc


def _darwin_current_uid_pids(libproc: Any) -> list[int]:
    """List the PIDs owned by the current effective UID through ``proc_listpids``."""
    uid = os.geteuid()
    needed = int(libproc.proc_listpids(_PROC_UID_ONLY, uid, None, 0))
    if needed <= 0:
        return []
    count = needed // ctypes.sizeof(ctypes.c_int32) + 64
    pids = (ctypes.c_int32 * count)()
    got = int(libproc.proc_listpids(_PROC_UID_ONLY, uid, pids, ctypes.sizeof(pids)))
    if got <= 0:
        return []
    return [int(pid) for pid in pids[: min(got // ctypes.sizeof(ctypes.c_int32), count)] if pid > 0]


def _darwin_current_user_holds_tcp_socket(matches: DarwinTcpMatch, *, libproc: Any = None) -> bool:
    """Report whether a process of the current user holds a matching TCP socket.

    Recent macOS releases (observed on 27.2) report only the caller's own
    sockets through ``net.inet.tcp.pcblist_n``. libproc still inspects every
    process of the current user, so a socket found there belongs to this user.
    A socket of another user stays invisible, and the lookup reports nothing.
    """
    if libproc is None:
        libproc = _darwin_load_libproc()
    return any(_darwin_pid_has_tcp_socket(libproc, pid, matches) for pid in _darwin_current_uid_pids(libproc))


def _darwin_collect_child_tree(
    libproc: Any,
    root_pid: int,
    expected_uid: int,
    pid_uid: Callable[[int], int | None],
) -> set[int]:
    """Collect ``{root_pid}`` and all live descendants owned by ``expected_uid``."""
    if pid_uid(root_pid) != expected_uid:
        return set()
    tree: set[int] = {root_pid}
    queue: list[int] = [root_pid]
    while queue:
        cur = queue.pop()
        for cpid in _darwin_list_child_pids(libproc, cur):
            if cpid not in tree and pid_uid(cpid) == expected_uid:
                tree.add(cpid)
                queue.append(cpid)
    return tree


def _darwin_verify_child_tree_peer(
    peer_port: int,
    local_port: int,
    root_pid: int,
    expected_uid: int,
    *,
    libproc: Any = None,
    listener: bool = False,
) -> bool:
    """Verify peer socket belongs to ``root_pid`` child tree + ``expected_uid`` on macOS.

    With ``listener`` the socket sought is the IPv4 TCP listener on
    ``peer_port`` (foreign port zero, foreign address ``0.0.0.0``, bound to
    ``127.0.0.1`` or ``0.0.0.0``); ``local_port`` is then ignored.
    """
    if libproc is None:
        libproc = _darwin_load_libproc()
    else:
        _darwin_bind_libproc(libproc)

    # PROC_PIDTBSDINFO = 3 (136B)
    def _pid_uid(pid: int) -> int | None:
        buf = ctypes.create_string_buffer(136)
        n = int(libproc.proc_pidinfo(pid, 3, 0, buf, len(buf)))
        if n != len(buf):
            return None
        actual, _, uid, _, ruid = struct.unpack_from("=5I", buf.raw, 12)
        if actual != pid or uid != ruid:
            return None
        return int(uid)

    tree = _darwin_collect_child_tree(libproc, root_pid, expected_uid, _pid_uid)
    if not tree:
        return False
    matches = _darwin_tcp_matcher(peer_port, local_port, listener=listener)
    return any(_darwin_pid_has_tcp_socket(libproc, pid, matches) for pid in tree)

# ---------------------------------------------------------------------------
# Windows kernel TCP tables and process trees (explicit 64-bit ctypes prototypes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Win32Apis:
    kernel32: Any
    advapi32: Any
    iphlpapi: Any
    process_entry_type: Any
    invalid_handle_value: int | None


def _win32_apis() -> _Win32Apis:
    """Load private ``WinDLL`` handles and declare explicit 64-bit prototypes.

    Private ``WinDLL`` instances keep these prototypes isolated from any other
    module using ``ctypes.windll``; ``HANDLE`` return types prevent pointer
    truncation of ``INVALID_HANDLE_VALUE`` and process/token handles.
    """
    if sys.platform != "win32":
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    from ctypes import wintypes

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    try:
        kernel32 = win_dll("kernel32", use_last_error=True)
        advapi32 = win_dll("advapi32", use_last_error=True)
        iphlpapi = win_dll("iphlpapi", use_last_error=True)
    except OSError as exc:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported") from exc

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD

    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    return _Win32Apis(
        kernel32=kernel32,
        advapi32=advapi32,
        iphlpapi=iphlpapi,
        process_entry_type=_ProcessEntry32W,
        invalid_handle_value=ctypes.c_void_p(-1).value,
    )


def _windows_lookup_loopback_owner_pid(peer_port: int, local_port: int) -> int | None:
    """Lookup owning PID of loopback TCP connection via GetExtendedTcpTable.

    ``TIME_WAIT`` rows and rows owned by PID 0 (System Idle / no owner) are ignored.
    """
    if sys.platform != "win32":
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    from ctypes import wintypes

    apis = _win32_apis()
    get_table = apis.iphlpapi.GetExtendedTcpTable
    af_inet = 2
    tcp_table_owner_pid_all = 5
    size = wintypes.DWORD(0)
    get_table(None, ctypes.byref(size), False, af_inet, tcp_table_owner_pid_all, 0)
    if size.value < 4:
        return None
    buf = ctypes.create_string_buffer(size.value + 4096)
    actual = wintypes.DWORD(len(buf))
    rc = int(get_table(buf, ctypes.byref(actual), False, af_inet, tcp_table_owner_pid_all, 0))
    if rc != 0:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    raw = buf.raw[: min(int(actual.value), len(buf))]
    if len(raw) < 4:
        return None
    num_entries = struct.unpack_from("<I", raw, 0)[0]
    loopback_dw = struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0]
    want_lport = socket.htons(peer_port)
    want_rport = socket.htons(local_port)
    off = 4
    for _ in range(num_entries):
        if off + 24 > len(raw):
            break
        state, laddr, lport, raddr, rport, pid = struct.unpack_from("<6I", raw, off)
        off += 24
        if state == _WIN_MIB_TCP_STATE_TIME_WAIT or pid == 0:
            continue
        if (
            laddr == loopback_dw
            and raddr == loopback_dw
            and (lport & 0xFFFF) == want_lport
            and (rport & 0xFFFF) == want_rport
        ):
            return int(pid)
    return None


def _windows_is_same_user_pid(pid: int) -> bool:
    if sys.platform != "win32":
        return False
    from ctypes import wintypes

    try:
        apis = _win32_apis()
    except BrowserProxyUnsupportedError:
        return False
    kernel32 = apis.kernel32
    advapi32 = apis.advapi32

    def _get_token_user_sid(proc_handle: Any) -> bytes | None:
        tok = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(proc_handle, 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            return None
        try:
            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))  # TokenUser
            if needed.value == 0:
                return None
            tbuf = ctypes.create_string_buffer(int(needed.value))
            if not advapi32.GetTokenInformation(tok, 1, tbuf, needed.value, ctypes.byref(needed)):
                return None
            sid_ptr = ctypes.c_void_p.from_buffer(tbuf).value
            if not sid_ptr:
                return None
            sid_len = int(advapi32.GetLengthSid(ctypes.c_void_p(sid_ptr)))
            if sid_len <= 0:
                return None
            return ctypes.string_at(sid_ptr, sid_len)
        finally:
            kernel32.CloseHandle(tok)

    cur_sid = _get_token_user_sid(kernel32.GetCurrentProcess())
    if cur_sid is None:
        return False
    hproc = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not hproc:
        return False
    try:
        other_sid = _get_token_user_sid(hproc)
    finally:
        kernel32.CloseHandle(hproc)
    return other_sid is not None and hmac.compare_digest(cur_sid, other_sid)


def _windows_collect_child_tree(root_pid: int) -> set[int]:
    if sys.platform != "win32":
        return set()
    apis = _win32_apis()
    kernel32 = apis.kernel32

    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if not snap or snap == apis.invalid_handle_value:
        raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
    children: dict[int, list[int]] = {}
    try:
        entry = apis.process_entry_type()
        entry.dwSize = ctypes.sizeof(apis.process_entry_type)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                children.setdefault(int(entry.th32ParentProcessID), []).append(
                    int(entry.th32ProcessID)
                )
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)

    tree: set[int] = {root_pid}
    queue = [root_pid]
    while queue:
        cur = queue.pop()
        for cpid in children.get(cur, ()):
            if cpid not in tree:
                tree.add(cpid)
                queue.append(cpid)
    return tree


def lookup_loopback_peer_uid(peer_port: int, local_port: int) -> int | None:
    """Reusable OS-API peer-UID lookup for a 127.0.0.1 TCP connection.

    Returns the numeric peer UID on Linux/macOS (or ``0``/``-1`` indicator on
    Windows; prefer ``is_loopback_peer_same_user`` for cross-platform checks).
    Raises ``BrowserProxyUnsupportedError('gateway_browser_proxy_unsupported')``
    if the platform API is unavailable.
    """
    if sys.platform.startswith("linux"):
        res = _linux_lookup_loopback_uid_inode(peer_port, local_port)
        return None if res is None else res[0]
    if sys.platform == "darwin":
        return _darwin_lookup_peer_uid(peer_port, local_port)
    if sys.platform == "win32":
        pid = _windows_lookup_loopback_owner_pid(peer_port, local_port)
        if pid is None:
            return None
        return 0 if _windows_is_same_user_pid(pid) else -1
    raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")


def is_loopback_peer_same_user(peer_port: int, local_port: int) -> bool:
    """Return True iff the loopback peer TCP socket belongs to the current user."""
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        uid = lookup_loopback_peer_uid(peer_port, local_port)
        return uid is not None and uid == os.getuid()
    if sys.platform == "win32":
        pid = _windows_lookup_loopback_owner_pid(peer_port, local_port)
        return pid is not None and _windows_is_same_user_pid(pid)
    raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")


def verify_peer_in_child_tree(peer_port: int, local_port: int, root_pid: int) -> bool:
    """Return True iff the loopback peer socket belongs ONLY to ``root_pid``'s child tree + current user.

    Fails closed by raising ``BrowserProxyUnsupportedError('gateway_browser_proxy_unsupported')``
    when the platform lacks supported kernel socket-owner inspection.
    """
    if root_pid <= 0:
        return False
    if sys.platform.startswith("linux"):
        expected_uid = os.getuid()
        res = _linux_lookup_loopback_uid_inode(peer_port, local_port)
        if res is None:
            return False
        uid, inode = res
        if uid != expected_uid or inode <= 0:
            return False
        tree = _linux_collect_child_tree(root_pid, expected_uid)
        if not tree:
            return False
        return any(_linux_pid_owns_inode(pid, inode) for pid in tree)
    if sys.platform == "darwin":
        return _darwin_verify_child_tree_peer(peer_port, local_port, root_pid, os.getuid())
    if sys.platform == "win32":
        owner_pid = _windows_lookup_loopback_owner_pid(peer_port, local_port)
        if owner_pid is None or not _windows_is_same_user_pid(owner_pid):
            return False
        tree = _windows_collect_child_tree(root_pid)
        return owner_pid in tree
    raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")


# ---------------------------------------------------------------------------
# HTTP CONNECT head parser & formatting helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ConnectRequest:
    method: str
    target: str
    headers: tuple[tuple[bytes, bytes], ...]


async def _read_http_header_block(
    reader: asyncio.StreamReader,
    *,
    max_bytes: int = MAX_CONNECT_HEADER_BYTES,
    timeout: float = DEFAULT_CONNECT_HEADER_TIMEOUT,
) -> bytes:
    """Read HTTP/1.x request or response header lines strictly up to ``\\r\\n\\r\\n``.

    Reads line-by-line terminated by ``\\n`` so:
      - zero bytes past ``\\r\\n\\r\\n`` are consumed (preserving subsequent TLS bytes),
      - bare ``\\n`` fails fast with 400 instead of waiting for timeout,
      - total header size is strictly bounded by ``max_bytes``.
    """
    lines: list[bytes] = []
    total = 0
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        rem = deadline - loop.time()
        if rem <= 0:
            raise ConnectRelayError("gateway_request_timeout", status=400)
        try:
            line = await asyncio.wait_for(reader.readuntil(b"\n"), timeout=rem)
        except asyncio.LimitOverrunError as exc:
            raise ConnectRelayError("gateway_headers_too_large", status=400) from exc
        except asyncio.IncompleteReadError as exc:
            raise ConnectRelayError("gateway_malformed_request", status=400) from exc
        except asyncio.TimeoutError as exc:
            raise ConnectRelayError("gateway_request_timeout", status=400) from exc

        total += len(line)
        if total > max_bytes:
            raise ConnectRelayError("gateway_headers_too_large", status=400)
        if not line.endswith(b"\r\n"):
            raise ConnectRelayError("gateway_malformed_request", status=400)
        body_line = line[:-2]
        if b"\r" in body_line or b"\n" in body_line:
            raise ConnectRelayError("gateway_malformed_request", status=400)
        if body_line == b"":
            if not lines:
                raise ConnectRelayError("gateway_malformed_request", status=400)
            return b"\r\n".join(lines)
        lines.append(body_line)


def _parse_connect_request(header_block: bytes) -> _ConnectRequest:
    if not header_block or b"\x00" in header_block:
        raise ConnectRelayError("gateway_malformed_request", status=400)
    # Reject bare LF / bare CR.
    i = 0
    n = len(header_block)
    while i < n:
        ch = header_block[i]
        if ch == 0x0A:
            raise ConnectRelayError("gateway_malformed_request", status=400)
        if ch == 0x0D:
            if i + 1 >= n or header_block[i + 1] != 0x0A:
                raise ConnectRelayError("gateway_malformed_request", status=400)
            i += 2
            continue
        i += 1

    lines = header_block.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not parts[0] or not parts[1] or not _HTTP_VERSION_RE.fullmatch(parts[2]):
        raise ConnectRelayError("gateway_malformed_request", status=400)

    try:
        method = parts[0].decode("ascii")
        target = parts[1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ConnectRelayError("gateway_malformed_request", status=400) from exc

    headers: list[tuple[bytes, bytes]] = []
    for line in lines[1:]:
        if not line or line[0] in (0x20, 0x09):
            raise ConnectRelayError("gateway_malformed_request", status=400)
        colon = line.find(b":")
        if colon <= 0:
            raise ConnectRelayError("gateway_malformed_request", status=400)
        name = line[:colon]
        val = line[colon + 1 :].strip(b" \t")
        if not _TCHAR_RE.fullmatch(name):
            raise ConnectRelayError("gateway_malformed_request", status=400)
        headers.append((name, val))

    return _ConnectRequest(method=method, target=target, headers=tuple(headers))


def _parse_http_response_head(header_block: bytes) -> tuple[int, list[tuple[bytes, bytes]]]:
    lines = header_block.split(b"\r\n")
    if not lines:
        raise ConnectRelayError("gateway_broker_rejected", status=502)
    status_parts = lines[0].split(b" ", 2)
    if len(status_parts) < 2 or not status_parts[0].startswith(b"HTTP/1."):
        raise ConnectRelayError("gateway_broker_rejected", status=502)
    try:
        status = int(status_parts[1].decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ConnectRelayError("gateway_broker_rejected", status=502) from exc
    headers: list[tuple[bytes, bytes]] = []
    for line in lines[1:]:
        colon = line.find(b":")
        if colon <= 0:
            continue
        headers.append((line[:colon].strip(), line[colon + 1 :].strip(b" \t")))
    return status, headers


def _format_connect_error(
    status: int,
    code: str,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> bytes:
    reason = {
        400: b"Bad Request",
        403: b"Forbidden",
        407: b"Proxy Authentication Required",
        408: b"Request Timeout",
        502: b"Bad Gateway",
        503: b"Service Unavailable",
    }.get(status, b"Error")
    body = json.dumps({"error": code}, separators=(",", ":")).encode("ascii")
    lines = [
        f"HTTP/1.1 {status} ".encode("ascii") + reason,
        b"Content-Type: application/json",
        f"Content-Length: {len(body)}".encode("ascii"),
        b"Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers:
            lines.append(k + b": " + v)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


# ---------------------------------------------------------------------------
# CONNECT Relay Configurations & Servers (:p2 and :p2b)
# ---------------------------------------------------------------------------


def _has_control_or_newline(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


@dataclass(frozen=True)
class ConnectBrokerConfig:
    """Upstream corporate CONNECT broker settings (TLS 1.2+)."""

    broker_url: str
    auth_username: str = "csk-gateway"
    zone_header: str | None = None
    expected_zone: str | None = None
    # Fail closed: a broker tunnel is only trusted after the broker echoes the zone.
    # Brokers without zone headers must opt out explicitly (require_zone_echo=False).
    require_zone_echo: bool = True
    ca_bundle_path: str | None = None
    ssl_context: ssl.SSLContext | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlsplit(self.broker_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("gateway_config_invalid: connect broker_url must use https://")
        if (
            not isinstance(self.auth_username, str)
            or not self.auth_username
            or len(self.auth_username) > 256
            or ":" in self.auth_username
            or any(ch.isspace() for ch in self.auth_username)
            or _has_control_or_newline(self.auth_username)
        ):
            raise ValueError("gateway_config_invalid: invalid connect auth_username")
        if self.require_zone_echo and (not self.zone_header or not self.expected_zone):
            raise ValueError(
                "gateway_config_invalid: require_zone_echo requires zone_header and expected_zone"
            )
        if self.zone_header is not None and not _TCHAR_RE.fullmatch(self.zone_header.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid zone_header")
        if self.expected_zone is not None:
            if (
                not isinstance(self.expected_zone, str)
                or len(self.expected_zone) > 4096
                or _has_control_or_newline(self.expected_zone)
                or any(not (0x20 <= ord(ch) <= 0x7E) for ch in self.expected_zone)
            ):
                raise ValueError("gateway_config_invalid: invalid expected_zone header value")


def is_canonical_inference_host(host: str) -> bool:
    """Return True if ``host`` matches a canonical inference/upload host never admitted via login_allowed_hosts."""
    return host_matches_any(host, gateway_config.DEFAULT_CLI_BLOCKED_HOSTS, allow_punycode_wildcard=True)


def is_login_phase_host_admitted(host: str, login_allowed_hosts: Sequence[str]) -> bool:
    """Return True iff ``host`` is admitted by ``login_allowed_hosts`` during login phase.

    Evaluates ``login_allowed_hosts`` ahead of wildcard ``blocked_hosts`` rules while
    unconditionally refusing canonical inference/upload hosts (``DEFAULT_CLI_BLOCKED_HOSTS``)
    and refusing Punycode (``xn--``) hostnames against wildcard/dot allowlist rules unless exact-matched.
    """
    if not login_allowed_hosts or is_canonical_inference_host(host):
        return False
    return host_matches_any(host, login_allowed_hosts, allow_punycode_wildcard=False)


@dataclass(frozen=True)
class ConnectRelayConfig:
    """Configuration for the :p2 CLI/GUI CONNECT relay listener."""

    broker: ConnectBrokerConfig | None = None
    blocked_hosts: tuple[str, ...] = ()
    run_allowed_hosts: tuple[str, ...] = ()
    login_allowed_hosts: tuple[str, ...] = ()
    gui_connect_allowed_hosts: tuple[str, ...] = ()
    unlisted_hosts: Literal["refuse", "upstream"] = "refuse"
    auth_mode: Literal["capability", "peer_uid"] = "capability"
    captured_proxy: str | None = field(default=None, repr=False)
    ca_bundle_path: str | None = None
    client_hello_timeout: float = DEFAULT_CLIENT_HELLO_TIMEOUT
    client_hello_max_bytes: int = MAX_CLIENT_HELLO_BYTES
    header_timeout: float = DEFAULT_CONNECT_HEADER_TIMEOUT
    dial_timeout: float = DEFAULT_UPSTREAM_DIAL_TIMEOUT
    epoch_file: Path | None = None
    epoch_poll_interval: float = DEFAULT_EPOCH_POLL_INTERVAL
    dns_resolver: DnsResolver | None = field(default=None, compare=False, repr=False)
    peer_uid_verifier: PeerVerifier | None = field(default=None, compare=False, repr=False)

    @property
    def active_allowed_hosts(self) -> tuple[str, ...]:
        if self.auth_mode == "peer_uid":
            return self.gui_connect_allowed_hosts
        return self.run_allowed_hosts

    @classmethod
    def from_gateway_profile(
        cls,
        profile: gateway_config.GatewayProfile,
        *,
        posture: str = "permissive",
        auth_mode: Literal["capability", "peer_uid"] = "capability",
        include_login_allowed_hosts: bool = False,
        captured_proxy: str | None = None,
        epoch_file: Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> ConnectRelayConfig:
        """Build a :p2 ConnectRelayConfig directly from a validated GatewayProfile."""
        relay = profile.connect_relay
        if relay is None:
            raise ValueError("gateway_config_invalid: gateway profile has no connect_relay configured")
        broker_cfg = ConnectBrokerConfig(
            broker_url=relay.broker_url,
            auth_username=relay.auth_username,
            zone_header=relay.zone_header,
            expected_zone=relay.zone_value,
            require_zone_echo=relay.require_zone_echo,
            ca_bundle_path=profile.ca_bundle_path,
            ssl_context=ssl_context,
        )
        effective_proxy = captured_proxy if captured_proxy is not None else profile.upstream_proxy
        return cls(
            broker=broker_cfg,
            blocked_hosts=relay.blocked_hosts,
            run_allowed_hosts=relay.run_allowed_hosts,
            login_allowed_hosts=relay.login_allowed_hosts if include_login_allowed_hosts else (),
            gui_connect_allowed_hosts=relay.gui_connect_allowed_hosts,
            unlisted_hosts=relay.effective_unlisted_hosts(posture=posture),
            auth_mode=auth_mode,
            captured_proxy=effective_proxy,
            ca_bundle_path=profile.ca_bundle_path,
            epoch_file=epoch_file,
        )


@dataclass(frozen=True)
class BrowserLoginConnectConfig:
    """Configuration for the :p2b bounded-TTL login-window browser listener."""

    root_pid: int
    login_allowed_hosts: tuple[str, ...]
    broker: ConnectBrokerConfig
    blocked_hosts: tuple[str, ...] = ()
    captured_proxy: str | None = field(default=None, repr=False)
    ttl_seconds: float = DEFAULT_LOGIN_TTL_SECONDS
    client_hello_timeout: float = DEFAULT_CLIENT_HELLO_TIMEOUT
    client_hello_max_bytes: int = MAX_CLIENT_HELLO_BYTES
    header_timeout: float = DEFAULT_CONNECT_HEADER_TIMEOUT
    dial_timeout: float = DEFAULT_UPSTREAM_DIAL_TIMEOUT
    epoch_file: Path | None = None
    epoch_poll_interval: float = DEFAULT_EPOCH_POLL_INTERVAL
    peer_verifier: PeerVerifier | None = field(default=None, compare=False, repr=False)

    @classmethod
    def from_gateway_profile(
        cls,
        profile: gateway_config.GatewayProfile,
        *,
        root_pid: int,
        captured_proxy: str | None = None,
        epoch_file: Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> BrowserLoginConnectConfig:
        """Build a :p2b BrowserLoginConnectConfig directly from a validated GatewayProfile."""
        relay = profile.connect_relay
        if relay is None:
            raise ValueError("gateway_config_invalid: gateway profile has no connect_relay configured")
        broker_cfg = ConnectBrokerConfig(
            broker_url=relay.broker_url,
            auth_username=relay.auth_username,
            zone_header=relay.zone_header,
            expected_zone=relay.zone_value,
            require_zone_echo=relay.require_zone_echo,
            ca_bundle_path=profile.ca_bundle_path,
            ssl_context=ssl_context,
        )
        effective_proxy = captured_proxy if captured_proxy is not None else profile.upstream_proxy
        return cls(
            root_pid=root_pid,
            login_allowed_hosts=relay.login_allowed_hosts,
            broker=broker_cfg,
            blocked_hosts=relay.blocked_hosts,
            captured_proxy=effective_proxy,
            ttl_seconds=float(relay.login_window_ttl_seconds),
            epoch_file=epoch_file,
        )


async def _default_dns_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0])
        if ip not in ips:
            ips.append(ip)
    return ips


def format_connect_authority(host: str, port: int) -> str:
    """Format ``host:port`` for a CONNECT request line, bracketing IPv6 literals."""
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return f"{host}:{port}"
    if isinstance(addr, ipaddress.IPv6Address):
        return f"[{addr.compressed}]:{port}"
    return f"{addr}:{port}"


async def _dial_via_http_proxy(
    proxy_url: str,
    target_host: str,
    target_port: int,
    *,
    timeout: float,
    ca_bundle_path: str | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    parsed = urllib.parse.urlsplit(proxy_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConnectRelayError("gateway_upstream_proxy_invalid", status=502)
    proxy_host = parsed.hostname
    proxy_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    proxy_ssl = (
        build_ssl_context(ca_bundle_path=ca_bundle_path) if parsed.scheme == "https" else None
    )

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                proxy_host,
                proxy_port,
                ssl=proxy_ssl,
                server_hostname=proxy_host if proxy_ssl is not None else None,
            ),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise ConnectRelayError("gateway_upstream_proxy_unreachable", status=502) from exc

    try:
        authority = format_connect_authority(target_host, target_port)
        req_lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
        ]
        # Preserve only explicit host-proxy credentials embedded in captured_proxy URL
        # (never corporate gateway credentials or zone headers).
        if parsed.username is not None:
            pw = parsed.password or ""
            raw_cred = f"{urllib.parse.unquote(parsed.username)}:{urllib.parse.unquote(pw)}".encode("utf-8")
            req_lines.append(
                "Proxy-Authorization: Basic " + base64.b64encode(raw_cred).decode("ascii")
            )
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
        writer.write(req_bytes)
        await writer.drain()

        resp_block = await _read_http_header_block(reader, max_bytes=65_536, timeout=timeout)
        status, _headers = _parse_http_response_head(resp_block)
        if status != 200:
            raise ConnectRelayError("gateway_upstream_proxy_rejected", status=502)
        return reader, writer
    except BaseException:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        raise


async def _dial_broker_tunnel(
    broker: ConnectBrokerConfig,
    target_host: str,
    access_token: str,
    *,
    captured_proxy: str | None,
    timeout: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Dial corporate CONNECT broker over TLS 1.2+, authenticate, and verify zone echo."""
    parsed = urllib.parse.urlsplit(broker.broker_url)
    assert parsed.hostname is not None
    broker_host = parsed.hostname
    broker_port = parsed.port or 443

    ssl_ctx = broker.ssl_context or build_ssl_context(ca_bundle_path=broker.ca_bundle_path)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if captured_proxy is not None:
        reader, writer = await _dial_via_http_proxy(
            captured_proxy,
            broker_host,
            broker_port,
            timeout=timeout,
            ca_bundle_path=broker.ca_bundle_path,
        )
        try:
            await asyncio.wait_for(
                writer.start_tls(ssl_ctx, server_hostname=broker_host),
                timeout=timeout,
            )
        except BaseException as exc:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise ConnectRelayError("gateway_broker_tls_failed", status=502) from exc
    else:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    broker_host,
                    broker_port,
                    ssl=ssl_ctx,
                    server_hostname=broker_host,
                ),
                timeout=timeout,
            )
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            raise ConnectRelayError("gateway_broker_unreachable", status=502) from exc

    try:
        cred_b64 = base64.b64encode(
            f"{broker.auth_username}:{access_token}".encode("utf-8")
        ).decode("ascii")
        target_authority = format_connect_authority(target_host, 443)
        lines = [
            f"CONNECT {target_authority} HTTP/1.1",
            f"Host: {target_authority}",
            f"Proxy-Authorization: Basic {cred_b64}",
        ]
        if broker.zone_header and broker.expected_zone is not None:
            lines.append(f"{broker.zone_header}: {broker.expected_zone}")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        await writer.drain()

        resp_block = await _read_http_header_block(reader, max_bytes=65_536, timeout=timeout)
        status, resp_headers = _parse_http_response_head(resp_block)
        # A CONNECT tunnel is established ONLY by a 2xx 200 response; 101 (protocol
        # switch) or any other status is refused.
        if status != 200:
            raise ConnectRelayError("gateway_broker_rejected", status=502)

        if broker.require_zone_echo:
            assert broker.zone_header is not None and broker.expected_zone is not None
            want_name = broker.zone_header.lower().encode("ascii")
            want_val = broker.expected_zone.encode("ascii")
            echoed = [v for k, v in resp_headers if k.lower() == want_name]
            # Refuse BOTH absent and mismatched (or duplicate) zone echo headers.
            if len(echoed) != 1 or not hmac.compare_digest(echoed[0].strip(), want_val):
                raise ConnectRelayError("gateway_zone_echo_mismatch", status=502)

        return reader, writer
    except BaseException:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        raise


async def _splice_bidirectional(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
    revoked_event: asyncio.Event,
) -> None:
    """Splice bytes bidirectionally until EOF, error, or active revocation."""

    async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while not revoked_event.is_set():
                data = await src.read(65_536)
                if not data:
                    with contextlib.suppress(OSError, RuntimeError):
                        if dst.can_write_eof():
                            dst.write_eof()
                    return
                dst.write(data)
                await dst.drain()
        except (OSError, ConnectionError, asyncio.CancelledError):
            return

    t_c2u: asyncio.Task[Any] = asyncio.create_task(_pump(client_reader, upstream_writer))
    t_u2c: asyncio.Task[Any] = asyncio.create_task(_pump(upstream_reader, client_writer))
    t_rev: asyncio.Task[Any] = asyncio.create_task(revoked_event.wait())
    try:
        done, _ = await asyncio.wait(
            {t_c2u, t_u2c, t_rev},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if t_rev in done:
            for t in (t_c2u, t_u2c):
                t.cancel()
        else:
            # One half finished; allow the reverse half to drain briefly or finish
            # unless revocation fires.
            remaining_pump = t_u2c if t_c2u in done else t_c2u
            done2, _ = await asyncio.wait(
                {remaining_pump, t_rev},
                timeout=2.0,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done2 or t_rev in done2:
                remaining_pump.cancel()
    finally:
        for t in (t_c2u, t_u2c, t_rev):
            if not t.done():
                t.cancel()
        await asyncio.gather(t_c2u, t_u2c, t_rev, return_exceptions=True)


class _BaseConnectServer:
    """Shared lifecycle, tunnel tracking, and active revocation for :p2 and :p2b."""

    def __init__(
        self,
        token_provider: TokenProvider | None,
        *,
        epoch_file: Path | None,
        epoch_poll_interval: float,
    ) -> None:
        self._token_provider = token_provider
        self._epoch_file = epoch_file
        self._epoch_poll_interval = epoch_poll_interval
        self._server: asyncio.AbstractServer | None = None
        self._port: int = 0
        self._revoked_event = asyncio.Event()
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._epoch_watcher_task: asyncio.Task[None] | None = None
        self._epoch_pin: EpochPin | None = EpochPin(epoch_file) if epoch_file is not None else None
        self._unsubscribe_revocation: Callable[[], None] | None = None
        self._closed = False

    @property
    def port(self) -> int:
        if self._port <= 0:
            raise RuntimeError("CONNECT relay server is not started")
        return self._port

    @property
    def revoked(self) -> bool:
        if self._revoked_event.is_set():
            return True
        if self._token_provider is not None and _provider_is_revoked(self._token_provider):
            self._revoked_event.set()
            return True
        return False

    def revoke(self) -> None:
        """Immediately signal revocation and close all open tunnels."""
        if not self._revoked_event.is_set():
            self._revoked_event.set()
        for writer in list(self._active_writers):
            with contextlib.suppress(Exception):
                writer.close()
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()

    async def _start_listener(self) -> None:
        if self._epoch_pin is not None:
            pin = self._epoch_pin
            if await asyncio.to_thread(pin.prime):
                self._revoked_event.set()
        self._server = await asyncio.start_server(
            self._on_client_connected,
            host="127.0.0.1",
            port=0,
        )
        sockets = self._server.sockets
        if not sockets:
            await self.stop()
            raise RuntimeError("failed to bind loopback CONNECT socket")
        self._port = int(sockets[0].getsockname()[1])

        if self._token_provider is not None:
            self._unsubscribe_revocation = _subscribe_revocation(
                self._token_provider, self.revoke
            )

        if self._epoch_file is not None:
            self._epoch_watcher_task = asyncio.create_task(self._watch_epoch_file())

    async def stop(self) -> None:
        if self._closed:
            return
        self._closed = True

        if self._unsubscribe_revocation is not None:
            with contextlib.suppress(Exception):
                self._unsubscribe_revocation()
            self._unsubscribe_revocation = None

        if self._epoch_watcher_task is not None:
            self._epoch_watcher_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._epoch_watcher_task
            self._epoch_watcher_task = None

        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

        for writer in list(self._active_writers):
            with contextlib.suppress(Exception):
                writer.close()
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)
            self._active_tasks.clear()
        self._active_writers.clear()

    async def _reverify_provider_after_epoch_advance(self, pin: EpochPin | None = None) -> bool:
        """Re-verify bound account identity after monotonic re-login without logout."""
        if self._token_provider is None:
            if pin is not None:
                pin.confirm_observed()
            return True
        try:
            await self._token_provider.get_access_token()
        except GatewayRevokedError:
            return False
        except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
            if _is_revocation_error_code(exc.code) or _provider_is_revoked(self._token_provider):
                return False
            # Transient error: do not revoke, but leave EpochPin unconfirmed so next poll retries.
            return True
        except Exception:
            if _provider_is_revoked(self._token_provider):
                return False
            return True
        if _provider_is_revoked(self._token_provider):
            return False
        if pin is not None:
            pin.confirm_observed()
        return True

    async def _watch_epoch_file(self) -> None:
        assert self._epoch_pin is not None
        pin = self._epoch_pin
        interval = max(0.05, self._epoch_poll_interval)
        while not self._closed and not self._revoked_event.is_set():
            if self._token_provider is not None and _provider_is_revoked(self._token_provider):
                self.revoke()
                return
            revoked, advanced = await asyncio.to_thread(pin.check_status)
            if revoked:
                self.revoke()
                return
            if advanced and not await self._reverify_provider_after_epoch_advance(pin):
                self.revoke()
                return
            await asyncio.sleep(interval)

    def _on_client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        code: str,
        *,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        with contextlib.suppress(OSError, ConnectionError):
            writer.write(_format_connect_error(status, code, extra_headers=extra_headers))
            await writer.drain()

    async def _acquire_token(self) -> str:
        if self.revoked:
            raise ConnectRelayError("gateway_session_revoked", status=503)
        if self._token_provider is None:
            raise ConnectRelayError("gateway_token_unavailable", status=503)
        try:
            token = await self._token_provider.get_access_token()
        except GatewayRevokedError as exc:
            self.revoke()
            raise ConnectRelayError("gateway_session_revoked", status=503) from exc
        except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
            if _is_revocation_error_code(exc.code) or self.revoked:
                self.revoke()
            raise ConnectRelayError(exc.code, status=503) from exc
        except GatewayProxyError as exc:
            raise ConnectRelayError(exc.code, status=503) from exc
        except Exception as exc:
            if self.revoked:
                raise ConnectRelayError("gateway_session_revoked", status=503) from exc
            raise ConnectRelayError("gateway_token_unavailable", status=503) from exc
        if not token or self.revoked:
            raise ConnectRelayError("gateway_session_revoked" if self.revoked else "gateway_token_unavailable", status=503)
        return token

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        raise NotImplementedError


@dataclass
class _ConnectSessionEntry:
    session_id: str
    cap: str
    expected_proxy_auth: bytes
    revoked_event: asyncio.Event = field(default_factory=asyncio.Event)
    writers: set[asyncio.StreamWriter] = field(default_factory=set)
    tasks: set[asyncio.Task[Any]] = field(default_factory=set)


class ConnectRelayServer(_BaseConnectServer):
    """Per-session or multi-session :p2 CONNECT relay (CLI capability auth or GUI peer-UID auth)."""

    def __init__(
        self,
        config: ConnectRelayConfig,
        token_provider: TokenProvider | None = None,
    ) -> None:
        super().__init__(
            token_provider,
            epoch_file=config.epoch_file,
            epoch_poll_interval=config.epoch_poll_interval,
        )
        self._config = config
        self._sessions: dict[str, _ConnectSessionEntry] = {}
        default_cap = self.register_session("default")
        self._capability = default_cap

    def register_session(self, session_id: str, *, cap: str | None = None) -> str:
        """Register an isolated per-session :p2 capability and return its secret token."""
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        cap_val = cap if cap is not None else secrets.token_hex(32)
        expected_raw = f"cap:{cap_val}".encode("ascii")
        expected_auth = b"Basic " + base64.b64encode(expected_raw)
        self._sessions[session_id] = _ConnectSessionEntry(
            session_id=session_id,
            cap=cap_val,
            expected_proxy_auth=expected_auth,
        )
        return cap_val

    def revoke_session(self, session_id: str) -> bool:
        """Revoke ONLY ``session_id``'s :p2 capability and sever its active tunnels."""
        entry = self._sessions.pop(session_id, None)
        if entry is None:
            return False
        if not entry.revoked_event.is_set():
            entry.revoked_event.set()
        for writer in list(entry.writers):
            with contextlib.suppress(Exception):
                writer.close()
        for task in list(entry.tasks):
            if not task.done():
                task.cancel()
        return True

    def revoke(self) -> None:
        super().revoke()
        for entry in list(self._sessions.values()):
            if not entry.revoked_event.is_set():
                entry.revoked_event.set()
            for writer in list(entry.writers):
                with contextlib.suppress(Exception):
                    writer.close()
            for task in list(entry.tasks):
                if not task.done():
                    task.cancel()
        self._sessions.clear()

    @property
    def capability(self) -> str:
        return self._capability

    @property
    def auth_mode(self) -> str:
        return self._config.auth_mode

    @property
    def proxy_url(self) -> str:
        """Return authenticated loopback proxy URL (CLI) or unauthenticated URL (GUI)."""
        if self._config.auth_mode == "capability":
            return f"http://cap:{self._capability}@127.0.0.1:{self.port}"
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        if self._server is not None:
            return
        await self._start_listener()

    async def __aenter__(self) -> ConnectRelayServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    def _match_capability_session(self, req: _ConnectRequest) -> _ConnectSessionEntry | None:
        auth_vals = [v for k, v in req.headers if k.lower() == b"proxy-authorization"]
        if len(auth_vals) != 1:
            return None
        provided = auth_vals[0].strip()
        matched: _ConnectSessionEntry | None = None
        for entry in list(self._sessions.values()):
            is_match = hmac.compare_digest(provided, entry.expected_proxy_auth)
            if is_match and matched is None:
                matched = entry
        return matched

    async def _resolve_unlisted_upstream(self, host: str) -> list[str]:
        """Resolve ``host`` exactly once and vet EVERY address against SSRF ranges."""
        if is_ssrf_blocked_hostname(host):
            raise ConnectRelayError("gateway_ssrf_blocked", status=403)
        resolver = self._config.dns_resolver or _default_dns_resolver
        try:
            resolved_ips = await asyncio.wait_for(
                resolver(host, 443),
                timeout=self._config.dial_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise ConnectRelayError("gateway_dns_failed", status=502) from exc
        if not resolved_ips:
            raise ConnectRelayError("gateway_dns_failed", status=502)

        vetted: list[str] = []
        for ip_str in resolved_ips:
            try:
                addr = ipaddress.ip_address(str(ip_str).split("%", 1)[0])
            except ValueError as exc:
                raise ConnectRelayError("gateway_ssrf_blocked", status=403) from exc
            if is_ssrf_blocked_ip(addr):
                raise ConnectRelayError("gateway_ssrf_blocked", status=403)
            vetted.append(str(addr))
        return vetted

    async def _dial_unlisted_upstream(
        self,
        host: str,
        vetted_ips: list[str] | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Dial an unlisted host via its vetted IP (never re-resolving the hostname).

        Both the direct path and the captured host-proxy path target the vetted IP
        literal, so a DNS answer that changes after vetting (rebinding) can never
        steer the tunnel to a loopback/private/metadata address.
        """
        if vetted_ips is None:
            vetted_ips = await self._resolve_unlisted_upstream(host)
        target_ip = vetted_ips[0]

        if self._config.captured_proxy is not None:
            effective_ca = self._config.ca_bundle_path or (
                self._config.broker.ca_bundle_path if self._config.broker is not None else None
            )
            return await _dial_via_http_proxy(
                self._config.captured_proxy,
                target_ip,
                443,
                timeout=self._config.dial_timeout,
                ca_bundle_path=effective_ca,
            )

        try:
            return await asyncio.wait_for(
                asyncio.open_connection(target_ip, 443),
                timeout=self._config.dial_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise ConnectRelayError("gateway_upstream_unreachable", status=502) from exc

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(writer)
        upstream_writer: asyncio.StreamWriter | None = None
        matched_session: _ConnectSessionEntry | None = None
        current_task = asyncio.current_task()
        try:
            # Verify GUI peer-UID immediately on accept while peer socket is live.
            peer_uid_ok = True
            peer_uid_unsupported = False
            if self._config.auth_mode == "peer_uid":
                peername = writer.get_extra_info("peername")
                sockname = writer.get_extra_info("sockname")
                if (
                    not peername
                    or not sockname
                    or peername[0] != "127.0.0.1"
                    or sockname[0] != "127.0.0.1"
                ):
                    peer_uid_ok = False
                else:
                    verifier = self._config.peer_uid_verifier or is_loopback_peer_same_user
                    try:
                        peer_uid_ok = verifier(int(peername[1]), int(sockname[1]))
                    except BrowserProxyUnsupportedError:
                        peer_uid_unsupported = True
                        peer_uid_ok = False

            header_block = await _read_http_header_block(
                reader,
                max_bytes=MAX_CONNECT_HEADER_BYTES,
                timeout=self._config.header_timeout,
            )
            req = _parse_connect_request(header_block)

            if peer_uid_unsupported:
                raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
            if not peer_uid_ok:
                raise ConnectRelayError("gateway_peer_uid_unauthorized", status=403)

            # Reject plain HTTP / non-CONNECT methods.
            if req.method != "CONNECT":
                raise ConnectRelayError("gateway_connect_method_forbidden", status=403)

            # Server-wide revocation fails closed with 503 before per-session lookup.
            if self.revoked:
                raise ConnectRelayError("gateway_session_revoked", status=503)

            # CLI capability authentication (deterministic local 407).
            if self._config.auth_mode == "capability":
                matched_session = self._match_capability_session(req)
                if matched_session is None:
                    await self._send_error(
                        writer,
                        407,
                        "gateway_proxy_auth_required",
                        extra_headers=[(b"Proxy-Authenticate", b'Basic realm="csk-gateway"')],
                    )
                    return
                matched_session.writers.add(writer)
                if current_task is not None:
                    matched_session.tasks.add(current_task)

            if self.revoked or (matched_session is not None and matched_session.revoked_event.is_set()):
                raise ConnectRelayError("gateway_session_revoked", status=503)

            # Strict <dns-host>:443 validation.
            host, _port = parse_connect_target(req.target)

            # Phase-split evaluation:
            # 1. During login phase (when login_allowed_hosts[] is configured on :p2),
            #    evaluate login_allowed_hosts[] explicitly ahead of wildcard blocked_hosts[]
            #    while unconditionally refusing canonical inference/upload hosts.
            # 2. In CLI mode ('capability'), blocked_hosts[] takes precedence over
            #    run_allowed_hosts[] and unlisted_hosts unless admitted by login_allowed_hosts[].
            # 3. In GUI mode ('peer_uid'), gui_connect_allowed_hosts[] is checked BEFORE
            #    blocked_hosts[] so wildcard blocked_hosts still block non-allowlisted siblings.
            login_admitted = (
                self._config.auth_mode != "peer_uid"
                and is_login_phase_host_admitted(host, self._config.login_allowed_hosts)
            )
            if (
                self._config.auth_mode != "peer_uid"
                and not login_admitted
                and host_matches_any(host, self._config.blocked_hosts, allow_punycode_wildcard=True)
            ):
                raise ConnectRelayError("gateway_host_blocked", status=403)

            # Allowed corporate broker hosts (login_allowed_hosts during login phase,
            # run_allowed_hosts for CLI, gui_connect_allowed_hosts for GUI).
            if login_admitted or host_matches_any(
                host,
                self._config.active_allowed_hosts,
                allow_punycode_wildcard=False,
            ):
                if self._config.broker is None:
                    raise ConnectRelayError("gateway_broker_unconfigured", status=502)
                token = await self._acquire_token()
                upstream_reader, upstream_writer = await _dial_broker_tunnel(
                    self._config.broker,
                    host,
                    token,
                    captured_proxy=self._config.captured_proxy,
                    timeout=self._config.dial_timeout,
                )
                self._active_writers.add(upstream_writer)
                if matched_session is not None:
                    matched_session.writers.add(upstream_writer)

                if self.revoked or (matched_session is not None and matched_session.revoked_event.is_set()):
                    return

                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()

                # Accumulate fragmented TLS ClientHello, verify SNI & ECH BEFORE
                # forwarding a single byte to the corporate broker.
                try:
                    peeked_raw = await peek_and_verify_client_hello(
                        reader,
                        host,
                        max_bytes=self._config.client_hello_max_bytes,
                        timeout=self._config.client_hello_timeout,
                    )
                except ConnectRelayError:
                    return

                if self.revoked or (matched_session is not None and matched_session.revoked_event.is_set()):
                    return

                upstream_writer.write(peeked_raw)
                await upstream_writer.drain()
                splice_rev = matched_session.revoked_event if matched_session is not None else self._revoked_event
                await _splice_bidirectional(
                    reader, writer, upstream_reader, upstream_writer, splice_rev
                )
                return

            # GUI mode blocked_hosts[] check AFTER gui_connect_allowed_hosts[] and BEFORE unlisted_hosts.
            if self._config.auth_mode == "peer_uid" and host_matches_any(
                host,
                self._config.blocked_hosts,
                allow_punycode_wildcard=True,
            ):
                raise ConnectRelayError("gateway_host_blocked", status=403)

            # Step C: Unlisted hosts ('refuse' in hardened, 'upstream' in standard).
            if self._config.unlisted_hosts == "refuse":
                raise ConnectRelayError("gateway_host_unlisted", status=403)

            vetted_ips = await self._resolve_unlisted_upstream(host)
            upstream_reader, upstream_writer = await self._dial_unlisted_upstream(host, vetted_ips)
            self._active_writers.add(upstream_writer)
            if matched_session is not None:
                matched_session.writers.add(upstream_writer)
            if self.revoked or (matched_session is not None and matched_session.revoked_event.is_set()):
                return

            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            # Step C carries zero corporate credentials, but it must still be TLS to
            # the very host that was vetted: peek the ClientHello and refuse non-TLS,
            # outer ECH (0xFE0D, which could conceal a blocked inner SNI), SNI != CONNECT
            # host, and any SNI naming a blocked host (SNI fronting).
            try:
                peeked_raw, hello = await peek_client_hello(
                    reader,
                    host,
                    max_bytes=self._config.client_hello_max_bytes,
                    timeout=self._config.client_hello_timeout,
                    reject_ech=True,
                )
            except ConnectRelayError:
                return
            if hello.has_ech or hello.sni is None or host_matches_any(hello.sni, self._config.blocked_hosts):
                return
            if self.revoked or (matched_session is not None and matched_session.revoked_event.is_set()):
                return

            upstream_writer.write(peeked_raw)
            await upstream_writer.drain()
            splice_rev = matched_session.revoked_event if matched_session is not None else self._revoked_event
            await _splice_bidirectional(
                reader, writer, upstream_reader, upstream_writer, splice_rev
            )
        except ConnectRelayError as exc:
            await self._send_error(writer, exc.status, exc.code)
        except asyncio.CancelledError:
            raise
        except (OSError, ConnectionError):
            pass
        finally:
            if matched_session is not None:
                matched_session.writers.discard(writer)
                if upstream_writer is not None:
                    matched_session.writers.discard(upstream_writer)
                if current_task is not None:
                    matched_session.tasks.discard(current_task)
            self._active_writers.discard(writer)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
            if upstream_writer is not None:
                self._active_writers.discard(upstream_writer)
                with contextlib.suppress(Exception):
                    upstream_writer.close()
                    await upstream_writer.wait_closed()


class BrowserLoginConnectServer(_BaseConnectServer):
    """Bounded-TTL :p2b CONNECT listener strictly for a spawned login browser PID tree."""

    def __init__(
        self,
        config: BrowserLoginConnectConfig,
        token_provider: TokenProvider,
    ) -> None:
        super().__init__(
            token_provider,
            epoch_file=config.epoch_file,
            epoch_poll_interval=config.epoch_poll_interval,
        )
        self._config = config
        self._ttl_task: asyncio.Task[None] | None = None

    @property
    def proxy_url(self) -> str:
        """Unauthenticated loopback proxy URL for Chromium --proxy-server (zero argv secrets)."""
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        if self._server is not None:
            return
        await self._start_listener()
        if self._config.ttl_seconds > 0:
            self._ttl_task = asyncio.create_task(self._ttl_watchdog())

    async def stop(self) -> None:
        if self._ttl_task is not None:
            self._ttl_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._ttl_task
            self._ttl_task = None
        await super().stop()

    async def __aenter__(self) -> BrowserLoginConnectServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    async def _ttl_watchdog(self) -> None:
        await asyncio.sleep(self._config.ttl_seconds)
        self.revoke()
        await self.stop()

    def _verify_peer_socket(self, writer: asyncio.StreamWriter) -> bool:
        peername = writer.get_extra_info("peername")
        sockname = writer.get_extra_info("sockname")
        if (
            not peername
            or not sockname
            or peername[0] != "127.0.0.1"
            or sockname[0] != "127.0.0.1"
        ):
            return False
        peer_port = int(peername[1])
        local_port = int(sockname[1])
        if self._config.peer_verifier is not None:
            return self._config.peer_verifier(peer_port, local_port)
        return verify_peer_in_child_tree(peer_port, local_port, self._config.root_pid)

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(writer)
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            # Verify peer belongs ONLY to spawned browser child PID tree + current UID
            # immediately upon accept while the peer socket is guaranteed open.
            peer_unsupported = False
            try:
                peer_authorized = self._verify_peer_socket(writer)
            except BrowserProxyUnsupportedError:
                peer_unsupported = True
                peer_authorized = False

            header_block = await _read_http_header_block(
                reader,
                max_bytes=MAX_CONNECT_HEADER_BYTES,
                timeout=self._config.header_timeout,
            )
            req = _parse_connect_request(header_block)

            if peer_unsupported:
                raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")
            if not peer_authorized:
                raise ConnectRelayError("gateway_peer_pid_unauthorized", status=403)

            if req.method != "CONNECT":
                raise ConnectRelayError("gateway_connect_method_forbidden", status=403)
            if self.revoked:
                raise ConnectRelayError("gateway_session_revoked", status=503)

            host, _port = parse_connect_target(req.target)

            # :p2b is strictly allowlist-only via login_allowed_hosts[] and NEVER forwards
            # unlisted hosts or canonical inference/upload hosts. Evaluating login_allowed_hosts[]
            # ahead of non-inference wildcard blocked_hosts[] keeps :p2, :p2b, and
            # BrowserLoginConnectConfig.from_gateway_profile() 100% consistent without rule stripping.
            if not host_matches_any(
                host,
                self._config.login_allowed_hosts,
                allow_punycode_wildcard=False,
            ):
                raise ConnectRelayError("gateway_login_host_not_allowed", status=403)
            if is_canonical_inference_host(host):
                raise ConnectRelayError("gateway_host_blocked", status=403)

            token = await self._acquire_token()
            upstream_reader, upstream_writer = await _dial_broker_tunnel(
                self._config.broker,
                host,
                token,
                captured_proxy=self._config.captured_proxy,
                timeout=self._config.dial_timeout,
            )
            self._active_writers.add(upstream_writer)

            if self.revoked:
                return

            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            try:
                peeked_raw = await peek_and_verify_client_hello(
                    reader,
                    host,
                    max_bytes=self._config.client_hello_max_bytes,
                    timeout=self._config.client_hello_timeout,
                )
            except ConnectRelayError:
                return

            if self.revoked:
                return

            upstream_writer.write(peeked_raw)
            await upstream_writer.drain()
            await _splice_bidirectional(
                reader, writer, upstream_reader, upstream_writer, self._revoked_event
            )
        except ConnectRelayError as exc:
            await self._send_error(writer, exc.status, exc.code)
        except asyncio.CancelledError:
            raise
        except (OSError, ConnectionError):
            pass
        finally:
            self._active_writers.discard(writer)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
            if upstream_writer is not None:
                self._active_writers.discard(upstream_writer)
                with contextlib.suppress(Exception):
                    upstream_writer.close()
                    await upstream_writer.wait_closed()
