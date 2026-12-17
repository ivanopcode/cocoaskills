"""Typed gateway configuration, validation, precedence resolution, and TLS helpers.

Strictly validates gateway profiles, CONNECT relay policies, PSL-checked host/suffix
rules, symmetric forbidden headers, full-segment provider prefixes, monotonic route
precedence, profile provider allowlist mapping, interactive-TTY harness selection,
and combined OS + corporate CA bundles.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
import hashlib
import http.cookiejar
import ipaddress
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile
from typing import TYPE_CHECKING, Any, Literal
import unicodedata
import urllib.parse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if TYPE_CHECKING:
    import httpx

from . import agent_config, config, git_trust, identifiers, launch_defaults, transactions
from .agent_env_adapters import ADAPTERS, resolve_harness_id

RouteMode = Literal["direct", "gateway"]
UnlistedHostsPolicy = Literal["upstream", "refuse"]
GatewayDriver = Literal["managed-gateway", "static-secret-gateway", "policy-proxy"]
GatewayAuthMode = Literal["oauth_device", "none", "static_secret"]
GatewaySwapMode = Literal["passthrough", "brokered_placeholder"]
GatewayLifecycle = Literal["per_session", "shared_pool"]
GatewayRpmOnLimit = Literal["queue", "refuse_429"]
CustodyTier = Literal[
    "tier1_same_uid_scripting",
    "tier2_app_bound_keychain",
    "tier3_hardware_non_exportable",
]

CUSTODY_TIER_TIER1: CustodyTier = "tier1_same_uid_scripting"
CUSTODY_TIER_TIER2: CustodyTier = "tier2_app_bound_keychain"
CUSTODY_TIER_TIER3: CustodyTier = "tier3_hardware_non_exportable"
CUSTODY_TIER_ORDER: dict[str, int] = {
    CUSTODY_TIER_TIER1: 1,
    CUSTODY_TIER_TIER2: 2,
    CUSTODY_TIER_TIER3: 3,
}

DEFAULT_CAPABILITY_HEADER = "X-Csk-Cap"
DEFAULT_AUTH_HEADER = "x-gateway-token"
DEFAULT_AUTH_PREFIX = "Bearer "
DEFAULT_MAX_HEADER_BYTES = 65536
MIN_MAX_HEADER_BYTES = 4096
MAX_MAX_HEADER_BYTES = 65536
DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS = 300
DEFAULT_LOGIN_WINDOW_TTL_SECONDS = 300
DEFAULT_RPM_MAX_QUEUE_WAIT_MS = 30_000
DEFAULT_TELEMETRY_SINK_PATH = "telemetry/gateway-usage.jsonl"
MAX_GATEWAY_CHAIN_HOPS = 4

# Native vendor authentication headers permitted ONLY as auth inject headers when
# auth.swap_mode == "brokered_placeholder" (strictly forbidden in passthrough mode
# and always forbidden in extra_headers).
VENDOR_AUTH_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "x-goog-api-key",
    }
)

# Canonical inference/upload hosts always unioned into CLI-mode connect_relay.blocked_hosts[].
DEFAULT_CLI_BLOCKED_HOSTS: tuple[str, ...] = (
    "api.anthropic.com",
    "api.openai.com",
    "chatgpt.com",
    ".chatgpt.com",
)

_RESERVED_GATEWAY_IDS: frozenset[str] = frozenset({"direct", "inherit", "auto", "none", "local"})

# RFC 7230 token characters for HTTP header field names.
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~:@!$&'()*+,;=-]+$")
_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_HHMM_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")

# Symmetric forbidden headers blocked on BOTH auth_header (inject_header) and extra_headers.
FORBIDDEN_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "x-goog-api-key",
        "chatgpt-account-id",
        "host",
        "connection",
        "keep-alive",
        "content-length",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "forwarded",
        "via",
        "cookie",
        "cookie2",
        "set-cookie",
        "origin",
        "referer",
        "content-encoding",
        "accept-encoding",
        "expect",
        "max-forwards",
        "x-csk-cap",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-accept",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    }
)

# Symmetric forbidden header prefixes blocked on BOTH auth_header and extra_headers.
FORBIDDEN_HEADER_PREFIXES: tuple[str, ...] = (
    "proxy-",
    "x-forwarded-",
    "x-csk-",
    "sec-fetch-",
)

# Fixed hop-by-hop headers (RFC 9110 §7.6.1) exposed for reverse-proxy hygiene.
HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

# Canonical provider origins allowed when mapping profile.providers through gateway.provider_prefixes.
CANONICAL_PROVIDER_ORIGINS: dict[str, tuple[str, ...]] = {
    "anthropic": ("https://api.anthropic.com",),
    "openai": ("https://api.openai.com",),
    "openrouter": ("https://openrouter.ai",),
    "gemini": ("https://generativelanguage.googleapis.com",),
}

# Embedded deterministic Public Suffix List (ICANN multi-label eTLDs + major private/cloud
# multi-tenant public suffixes). Single-label TLDs are always rejected structurally.
_MULTI_LABEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        # UK
        "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "plc.uk", "sch.uk",
        "nhs.uk", "police.uk", "mod.uk",
        # Australia
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "csiro.au",
        # Japan
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "ad.jp",
        # China / Hong Kong / Taiwan / Singapore
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
        "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk", "idv.hk",
        "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw", "club.tw",
        "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg", "per.sg",
        # Brazil / Latin America
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "dev.br", "ind.br",
        "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
        "com.co", "net.co", "org.co", "gov.co", "edu.co",
        "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
        "com.cl", "co.cl",
        # India / New Zealand / South Africa / Korea
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in", "ac.in", "edu.in",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz", "geek.nz", "gen.nz",
        "co.za", "net.za", "org.za", "gov.za", "ac.za", "edu.za", "web.za",
        "co.kr", "ne.kr", "or.kr", "go.kr", "ac.kr", "re.kr", "pe.kr", "ms.kr",
        # Europe / Middle East / SE Asia
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr",
        "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl", "info.pl", "biz.pl",
        "co.il", "org.il", "gov.il", "ac.il", "net.il", "muni.il",
        "co.id", "or.id", "go.id", "ac.id", "web.id", "my.id", "sch.id",
        "com.my", "net.my", "org.my", "gov.my", "edu.my",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
        "co.th", "or.th", "go.th", "ac.th", "in.th", "mi.th",
        "com.ru", "net.ru", "org.ru", "pp.ru", "spb.ru", "msk.ru",
        "com.de", "co.de",
        "asso.fr", "nom.fr", "prd.fr", "tm.fr", "gouv.fr", "com.fr",
        "com.es", "nom.es", "org.es", "gob.es", "edu.es",
        "co.it", "gov.it", "edu.it",
        "co.nl", "com.pt", "org.pt", "gov.pt", "edu.pt",
        "co.at", "or.at", "gv.at", "ac.at",
        "eu.org", "int.eu",
        # North America
        "gov.ca", "gc.ca", "ab.ca", "bc.ca", "mb.ca", "nb.ca", "nl.ca", "ns.ca",
        "nt.ca", "nu.ca", "on.ca", "pe.ca", "qc.ca", "sk.ca", "yk.ca",
        "fed.us", "k12.us", "cc.us", "lib.us", "state.us", "dni.us", "isa.us", "nsn.us",
        # Special / RFC 2606 & RFC 6761 reserved labels that are not multi-tenant corp suffixes
        "home.arpa", "in-addr.arpa", "ip6.arpa",
        # Private / Cloud multi-tenant public suffixes (PSL Private Section)
        "github.io", "gitlab.io", "bitbucket.io", "pages.dev", "workers.dev",
        "vercel.app", "netlify.app", "netlify.com", "now.sh", "herokuapp.com", "herokudns.com",
        "appspot.com", "run.app", "web.app", "firebaseapp.com", "firebaseio.com", "cloudfunctions.net",
        "storage.googleapis.com", "googleusercontent.com", "googleapis.com", "withgoogle.com",
        "amazonaws.com", "s3.amazonaws.com", "s3-website.amazonaws.com", "dualstack.amazonaws.com",
        "lambda-url.amazonaws.com", "amplifyapp.com", "awsglobalaccelerator.com",
        "cloudfront.net", "elasticbeanstalk.com",
        "execute-api.amazonaws.com", "awsapprunner.com", "on.aws",
        "azurewebsites.net", "blob.core.windows.net", "queue.core.windows.net",
        "table.core.windows.net", "file.core.windows.net", "dfs.core.windows.net",
        "web.core.windows.net", "database.windows.net", "servicebus.windows.net",
        "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net", "azureedge.net", "azurecr.io",
        "azurestaticapps.net", "azurefd.net", "azure-api.net",
        "cloudflareworkers.com", "cloudflareaccess.com", "r2.cloudflarestorage.com",
        "fastly.net", "fastlylb.net", "global.ssl.fastly.net",
        "akamaized.net", "akamaihd.net", "edgekey.net", "edgesuite.net", "b-cdn.net",
        "fly.dev", "onrender.com", "railway.app", "up.railway.app", "koyeb.app",
        "deno.dev", "val.run", "ondigitalocean.app", "digitaloceanspaces.com",
        "linodeobjects.com", "backblazeb2.com", "pythonanywhere.com",
        "streamlit.app", "gradio.live", "github.dev", "githubusercontent.com",
        "sourceforge.io", "codeberg.page",
        "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev",
        "localtunnel.me", "loca.lt", "serveo.net", "trycloudflare.com", "r2.dev", "hf.space",
        "replit.dev", "repl.co", "glitch.me", "surge.sh", "readthedocs.io",
        "ddns.net", "duckdns.org", "nip.io", "sslip.io", "xip.io", "localtest.me",
        "dyndns.org", "no-ip.org", "no-ip.biz", "no-ip.info", "ts.net",
        # Additional ICANN multi-label eTLDs & SLD registries
        "com.sa", "net.sa", "org.sa", "gov.sa", "com.eg", "com.ng", "org.ng", "gov.ng",
        "com.pk", "net.pk", "org.pk", "gov.pk", "com.bd", "co.ke", "co.tz", "co.ug",
        "com.uy", "com.py", "com.bo", "com.ec", "com.ve", "com.do", "com.gt", "com.pa",
        "com.cr", "co.cr", "ac.be", "gov.ie", "com.gr", "net.gr", "org.gr", "edu.gr", "gov.gr",
        "com.ro", "org.ro", "com.hr", "com.rs", "co.rs", "org.rs", "com.bg", "com.ee",
        "com.lv", "com.lt", "gov.se", "pp.se", "co.no", "priv.no", "co.dk", "co.ch",
        "tokyo.jp", "osaka.jp", "kyoto.jp", "yokohama.jp", "nagoya.jp", "sapporo.jp",
        "kobe.jp", "sendai.jp", "kawasaki.jp", "fukuoka.jp",
        "uk.com", "us.com", "eu.com", "de.com", "cn.com", "gb.com", "jpn.com",
        "ru.com", "sa.com", "se.com", "za.com", "br.com", "co.com", "uk.net", "gb.net",
    }
)

# Wildcard PSL parents: any `<label>.<parent>` is itself a public suffix (so a valid host
# or suffix rule must have at least two labels beneath `<parent>`).
_WILDCARD_PUBLIC_SUFFIX_PARENTS: frozenset[str] = frozenset(
    {
        "ck", "fk", "jm", "kh", "kw", "mm", "np", "pg", "ye", "zw",
        "compute.amazonaws.com",
        "compute-1.amazonaws.com",
        "s3.amazonaws.com",
        "s3-website.amazonaws.com",
        "elb.amazonaws.com",
        "execute-api.amazonaws.com",
        "lambda-url.amazonaws.com",
        "azurecontainer.io",
        "cloudapp.azure.com",
        "digitaloceanspaces.com",
        "r2.cloudflarestorage.com",
        "cloudfunctions.net",
        "a.run.app",
        "platform.sh",
    }
)

_LOOPBACK_NO_PROXY_ENTRIES: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")


class _DenyAllCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """CookiePolicy that unconditionally refuses storing or emitting any HTTP cookies."""

    def set_ok(self, cookie: Any, request: Any) -> bool:
        del cookie, request
        return False

    def return_ok(self, cookie: Any, request: Any) -> bool:
        del cookie, request
        return False

    def domain_return_ok(self, domain: str, request: Any) -> bool:
        del domain, request
        return False

    def path_return_ok(self, path: str, request: Any) -> bool:
        del path, request
        return False


class NullCookieJar(http.cookiejar.CookieJar):
    """No-op ``CookieJar`` that refuses to store or emit cookies in ``httpx`` clients.

    Pass ``cookies=NullCookieJar()`` (or its alias ``DisabledCookies()``) directly to
    ``httpx.Client`` / ``httpx.AsyncClient``: ``httpx.Cookies`` preserves ``CookieJar``
    instances verbatim while copying ``Cookies`` subclasses into a fresh default
    ``CookieJar``.
    """

    def __init__(self) -> None:
        super().__init__(policy=_DenyAllCookiePolicy())

    @property
    def jar(self) -> NullCookieJar:
        return self

    def set_cookie(self, cookie: Any) -> None:
        del cookie

    def extract_cookies(self, response: Any, request: Any = None) -> None:
        del response, request

    def add_cookie_header(self, request: Any) -> None:
        del request

    def set_cookie_header(self, request: Any) -> None:
        del request

    def set(self, name: str, value: str, domain: str = "", path: str = "/") -> None:
        del name, value, domain, path

    def update(self, cookies: Any = None) -> None:
        del cookies

    def __setitem__(self, name: str, value: str) -> None:
        del name, value


DisabledCookies = NullCookieJar


def build_httpx_proxy(
    proxy_url: str | None,
    ssl_ctx: ssl.SSLContext,
) -> str | httpx.Proxy | None:
    """Wrap ``https://`` upstream proxy URLs in ``httpx.Proxy(..., ssl_context=ssl_ctx)``."""
    import httpx
    if not proxy_url:
        return None
    if proxy_url.lower().startswith("https://"):
        return httpx.Proxy(url=proxy_url, ssl_context=ssl_ctx)
    return proxy_url


class GatewayConfigError(ValueError):
    """Typed gateway configuration / routing refusal carrying a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _has_control_or_newline(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _reject_unknown_keys(raw: Mapping[str, Any], allowed: Collection[str], context: str) -> None:
    unknown = sorted(set(raw.keys()) - set(allowed))
    if unknown:
        joined = ", ".join(repr(k) for k in unknown)
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context} contains unsupported field(s): {joined}",
        )


def enforce_min_custody_tier(
    min_custody_tier: str | None,
    actual_tier: str = CUSTODY_TIER_TIER1,
    *,
    context: str = "gateway",
) -> None:
    """Fail closed with ``custody_tier_insufficient`` when ``actual_tier`` is below ``min_custody_tier``."""
    if min_custody_tier is None:
        return
    if min_custody_tier not in CUSTODY_TIER_ORDER:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: unknown security.min_custody_tier {min_custody_tier!r}",
        )
    if actual_tier not in CUSTODY_TIER_ORDER:
        raise GatewayConfigError(
            "custody_tier_insufficient",
            f"{context}: unknown actual custody tier {actual_tier!r} cannot satisfy {min_custody_tier!r}",
        )
    if CUSTODY_TIER_ORDER[actual_tier] < CUSTODY_TIER_ORDER[min_custody_tier]:
        raise GatewayConfigError(
            "custody_tier_insufficient",
            f"{context}: custody tier {actual_tier!r} does not meet required minimum {min_custody_tier!r}",
        )


def validate_header_name(
    name: Any,
    *,
    context: str,
    capability_header: str = DEFAULT_CAPABILITY_HEADER,
    allow_vendor_auth: bool = False,
) -> str:
    """Validate an HTTP header name with symmetric forbidden-header rules.

    In default ``passthrough`` mode (``allow_vendor_auth=False``), both
    ``auth.inject_header`` (``auth_header``) and ``extra_headers`` keys are
    checked against the exact same forbidden headers and prefixes (including
    ``Authorization``, ``X-Api-Key``, ``x-goog-api-key``, ``Chatgpt-Account-Id``,
    ``Host``, ``Connection``, ``Content-Length``, ``Transfer-Encoding``,
    ``Proxy-*``, ``X-Forwarded-*``, ``Forwarded``, ``Cookie``, ``X-Csk-*``,
    ``Sec-Fetch-*``, etc.).

    When ``allow_vendor_auth=True`` (exclusively for ``auth.swap_mode == "brokered_placeholder"``),
    native vendor credential headers in ``VENDOR_AUTH_HEADER_NAMES`` are permitted
    while all transport, framing, cookie, and capability headers remain forbidden.
    """
    if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: invalid HTTP header name",
        )
    lower = name.lower()
    cap_lower = capability_header.lower()
    if lower == cap_lower:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: forbidden HTTP header {name!r}",
        )
    if allow_vendor_auth and lower in VENDOR_AUTH_HEADER_NAMES:
        return name
    if lower in FORBIDDEN_HEADER_NAMES or lower.startswith(FORBIDDEN_HEADER_PREFIXES):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: forbidden HTTP header {name!r}",
        )
    return name


def validate_header_value(value: Any, *, context: str, allow_empty: bool = False) -> str:
    """Validate an HTTP header value as printable ASCII without CRLF/control injection."""
    if not isinstance(value, str):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: header value must be a string")
    if (not allow_empty and not value) or len(value) > 4096:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: header value length out of bounds")
    if _has_control_or_newline(value) or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: header value must contain only printable ASCII characters",
        )
    return value


def normalize_gateway_url(
    raw: Any,
    *,
    field_name: str = "url",
    allow_path: bool = True,
) -> str:
    """Validate and normalize an HTTPS gateway/broker/issuer URL.

    Enforces:
    - HTTPS scheme only
    - No trailing slash (explicitly rejected rather than silently stripped)
    - No userinfo, query, fragment, percent escapes, backslashes, or dot segments
    - Normalized lowercase scheme and host, default :443 removed
    """
    if not isinstance(raw, str) or not raw or len(raw) > 2048:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{field_name}: must be a non-empty HTTPS URL string",
        )
    if _has_control_or_newline(raw) or any(ch.isspace() for ch in raw):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{field_name}: URL must not contain whitespace or control characters",
        )
    if raw.endswith("/"):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{field_name}: URL must not have a trailing slash",
        )
    if "\\" in raw or "%" in raw:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{field_name}: URL must not contain backslashes or percent escapes",
        )
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: malformed URL") from exc
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: HTTPS scheme is required")
    if parsed.username is not None or parsed.password is not None:
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: URL credentials are forbidden")
    if parsed.query or parsed.fragment or "?" in raw or "#" in raw:
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: URL query and fragment are forbidden")
    host = (parsed.hostname or "").lower()
    if not host:
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: URL host is required")
    if host.endswith("."):
        raise GatewayConfigError("gateway_config_invalid", f"{field_name}: URL host must not end with '.'")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
        if _is_ip_or_numeric_host(host):
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"{field_name}: non-canonical numeric IP hostname is forbidden",
            )
        labels = host.split(".")
        if len(host) > 253 or any(_DNS_LABEL_RE.fullmatch(lbl) is None for lbl in labels):
            raise GatewayConfigError("gateway_config_invalid", f"{field_name}: invalid URL hostname")
    else:
        host = str(ip_obj)
    path = parsed.path
    if path:
        if not allow_path:
            raise GatewayConfigError("gateway_config_invalid", f"{field_name}: URL path is not permitted")
        if "//" in path or path.endswith("/"):
            raise GatewayConfigError("gateway_config_invalid", f"{field_name}: invalid URL path")
        segments = path.split("/")[1:]
        for seg in segments:
            if not seg or seg in {".", ".."} or ";" in seg or _PATH_SEGMENT_RE.fullmatch(seg) is None:
                raise GatewayConfigError("gateway_config_invalid", f"{field_name}: invalid URL path segment")
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        if not (1 <= port <= 65535):
            raise GatewayConfigError("gateway_config_invalid", f"{field_name}: invalid port")
        if port != 443:
            authority = f"{authority}:{port}"
    return urllib.parse.urlunsplit(("https", authority, path, "", ""))


def url_origin(normalized_https_url: str) -> str:
    """Return the normalized ``https://host[:port]`` origin of a validated URL."""
    parsed = urllib.parse.urlsplit(normalized_https_url)
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), "", "", ""))


def normalize_origin(raw: Any, *, field_name: str = "origin") -> str:
    """Validate and normalize an HTTPS origin (scheme + authority only, no path/trailing slash)."""
    return normalize_gateway_url(raw, field_name=field_name, allow_path=False)


def validate_path_prefix(raw: Any, *, context: str) -> str:
    """Validate a canonical full-segment path prefix (e.g. ``/anthropic`` or ``/v1/openai``)."""
    if not isinstance(raw, str) or not raw or len(raw) > 512:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: path prefix must be a non-empty string")
    if _has_control_or_newline(raw) or any(ch.isspace() for ch in raw):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: path prefix must not contain whitespace/controls")
    if not raw.startswith("/"):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: path prefix must start with '/'")
    if raw == "/" or raw.endswith("/"):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: path prefix must be a non-root path without trailing slash",
        )
    if "//" in raw or "\\" in raw or "%" in raw or "?" in raw or "#" in raw:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: ambiguous path prefix rejected")
    segments = raw.split("/")[1:]
    for seg in segments:
        if not seg or seg in {".", ".."} or ";" in seg or _PATH_SEGMENT_RE.fullmatch(seg) is None:
            raise GatewayConfigError("gateway_config_invalid", f"{context}: invalid path prefix segment")
    return raw


def path_matches_segment_prefix(path: str, prefix: str) -> bool:
    """Return True iff ``path`` matches ``prefix`` strictly on a full segment boundary."""
    if not prefix.startswith("/") or prefix.endswith("/"):
        return False
    return path == prefix or path.startswith(prefix + "/")


def is_public_suffix(domain: str) -> bool:
    """Return True if ``domain`` (lowercase, no leading/trailing dot) is a TLD or Public Suffix."""
    clean = domain.lower()
    if not clean or "." not in clean:
        return True
    if clean in _MULTI_LABEL_PUBLIC_SUFFIXES or clean in _WILDCARD_PUBLIC_SUFFIX_PARENTS:
        return True
    labels = clean.split(".")
    # Check wildcard PSL parents (e.g. `foo.ck` where `*.ck` is a public suffix).
    for idx in range(1, len(labels)):
        parent = ".".join(labels[idx:])
        if parent in _WILDCARD_PUBLIC_SUFFIX_PARENTS and idx == 1:
            return True
    return False


def _is_ip_or_numeric_host(candidate: str) -> bool:
    stripped = candidate.strip("[]")
    if not stripped:
        return False
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    labels = stripped.split(".")
    # Reject shorthand/obsolete IPv4 numeric forms (127.1, 0x7f000001, 0177.0.0.1, 127.0x1, etc.)
    if 1 <= len(labels) <= 4 and all(_NUMERIC_IP_LABEL_RE.fullmatch(lbl) is not None for lbl in labels):
        return True
    # Reject all-numeric or hex-numeric final label (invalid DNS TLD).
    if labels and _NUMERIC_IP_LABEL_RE.fullmatch(labels[-1]) is not None:
        return True
    return False


def validate_psl_host_rule(
    raw: Any,
    *,
    context: str,
    allow_wildcard_star: bool = False,
) -> str:
    """Validate a PSL-checked DNS hostname or leading-dot suffix rule.

    Rejects:
    - Bare TLDs / single-label hosts (`com`, `.com`, `localhost`)
    - Multi-label Public Suffixes (`.co.uk`, `co.uk`, `.com.au`, `.github.io`, etc.)
    - IPv4/IPv6 literals (`127.0.0.1`, `::1`, `[::1]`)
    - Ports, schemes, paths, trailing dots, invalid DNS labels, and bare wildcards (`*`, `*.com`)
    """
    if not isinstance(raw, str) or not raw or len(raw) > 255:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: host rule must be a non-empty string")
    if _has_control_or_newline(raw) or any(ch.isspace() for ch in raw):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: host rule must not contain whitespace/controls")
    lower = raw.lower()
    if "://" in lower or "/" in lower or "\\" in lower or ":" in lower or "@" in lower or "?" in lower or "#" in lower:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: invalid host rule {raw!r}")
    if lower.endswith(".") or ".." in lower:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: invalid host rule {raw!r}")

    prefix = ""
    domain = lower
    if lower.startswith("*."):
        if not allow_wildcard_star:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"{context}: use leading-dot suffix '.domain' instead of wildcard {raw!r}",
            )
        prefix = "*."
        domain = lower[2:]
    elif lower.startswith("."):
        prefix = "."
        domain = lower[1:]

    if "*" in domain or not domain or len(domain) > 253:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: invalid host rule {raw!r}")
    if _is_ip_or_numeric_host(domain):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: IP literals are forbidden ({raw!r})")
    labels = domain.split(".")
    if len(labels) < 2:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: bare TLD or single-label host forbidden ({raw!r})",
        )
    if any(_DNS_LABEL_RE.fullmatch(lbl) is None for lbl in labels):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: invalid DNS label in {raw!r}")
    if is_public_suffix(domain):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: public suffix / eTLD forbidden ({raw!r})",
        )
    return prefix + domain


def is_valid_ascii_dns_hostname(hostname: str) -> bool:
    """Return True iff ``hostname`` is a valid ASCII LDH DNS hostname (optional single trailing dot)."""
    if not isinstance(hostname, str) or not hostname or not hostname.isascii() or len(hostname) > 253:
        return False
    if "\\" in hostname:
        return False
    host = hostname[:-1] if hostname.endswith(".") else hostname
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    labels = host.lower().split(".")
    return all(_DNS_LABEL_RE.fullmatch(lbl) is not None for lbl in labels)


def no_proxy_suffix_rule(rule: str) -> str:
    """Normalize an ``internal_no_proxy_suffixes`` entry to suffix form (``.domain``)."""
    stripped = rule.strip().lower()
    if stripped.endswith("."):
        stripped = stripped[:-1]
    if stripped.startswith("*."):
        stripped = stripped[2:]
    stripped = stripped.lstrip(".")
    return f".{stripped}" if stripped else ""


def host_matches_no_proxy_suffixes(hostname: str, suffixes: Sequence[str]) -> bool:
    """Return True if ``hostname`` matches any ``internal_no_proxy_suffixes`` rule as a suffix."""
    for suffix in suffixes:
        norm_rule = no_proxy_suffix_rule(suffix)
        if norm_rule and host_matches_rule(hostname, norm_rule):
            return True
    return False


def _has_punycode_label(hostname: str) -> bool:
    return any(label.startswith("xn--") for label in hostname.split("."))


def host_matches_rule(hostname: str, rule: str, *, allow_punycode_wildcard: bool = False) -> bool:
    """Return True if a valid ASCII DNS ``hostname`` matches a validated ``rule``.

    By default, any hostname containing a Punycode (``xn--``) label is refused against
    wildcard (``*.domain``) and suffix (``.domain``) rules unless exact-matched. Denylist
    callers pass ``allow_punycode_wildcard=True`` so wildcard block rules still deny
    Punycode subdomains.
    """
    if not is_valid_ascii_dns_hostname(hostname):
        return False
    if not isinstance(rule, str) or not rule or not rule.isascii() or "\\" in rule:
        return False
    host = (hostname[:-1] if hostname.endswith(".") else hostname).lower()
    r = (rule[:-1] if rule.endswith(".") else rule).lower()
    if not host or not r:
        return False
    if r.startswith("*."):
        domain = r[2:]
        if not is_valid_ascii_dns_hostname(domain):
            return False
        if not allow_punycode_wildcard and _has_punycode_label(host):
            return False
        suffix = "." + domain
        return host.endswith(suffix) and len(host) > len(suffix)
    if r.startswith("."):
        bare = r[1:]
        if not is_valid_ascii_dns_hostname(bare):
            return False
        if not allow_punycode_wildcard and _has_punycode_label(host):
            return False
        return host == bare or host.endswith(r)
    if not is_valid_ascii_dns_hostname(r):
        return False
    return host == r


def host_rules_overlap(rule_a: str, rule_b: str) -> bool:
    """Return True if there exists any DNS hostname matched by both ``rule_a`` and ``rule_b``."""
    a = rule_a.lower().rstrip(".")
    b = rule_b.lower().rstrip(".")
    if not a or not b:
        return False
    if a == b:
        return True

    def _kind_and_domain(r: str) -> tuple[str, str]:
        if r.startswith("*."):
            return "star", r[2:]
        if r.startswith("."):
            return "dot", r[1:]
        return "exact", r

    ka, da = _kind_and_domain(a)
    kb, db = _kind_and_domain(b)
    if ka == "exact" and kb == "exact":
        return da == db
    if ka == "exact":
        return host_matches_rule(da, b, allow_punycode_wildcard=True)
    if kb == "exact":
        return host_matches_rule(db, a, allow_punycode_wildcard=True)
    # Both are suffix rules (`.` or `*.`): overlap iff one domain equals or is a subdomain of the other.
    return da == db or da.endswith("." + db) or db.endswith("." + da)


def _validate_host_rule_list(
    raw: Any,
    *,
    context: str,
    allow_wildcard_star: bool = False,
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be a list of host rules")
    normalized: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        rule = validate_psl_host_rule(
            item,
            context=f"{context}[{idx}]",
            allow_wildcard_star=allow_wildcard_star,
        )
        if rule in seen:
            raise GatewayConfigError("gateway_config_invalid", f"{context}: duplicate entry {rule!r}")
        seen.add(rule)
        normalized.append(rule)
    return tuple(normalized)


def _assert_disjoint_host_lists(
    left: Sequence[str],
    left_name: str,
    right: Sequence[str],
    right_name: str,
    *,
    left_as_suffix: bool | None = None,
    right_as_suffix: bool | None = None,
) -> None:
    use_left_suffix = ("internal_no_proxy_suffixes" in left_name) if left_as_suffix is None else left_as_suffix
    use_right_suffix = ("internal_no_proxy_suffixes" in right_name) if right_as_suffix is None else right_as_suffix
    for a in left:
        norm_a = no_proxy_suffix_rule(a) if use_left_suffix else a
        for b in right:
            norm_b = no_proxy_suffix_rule(b) if use_right_suffix else b
            if host_rules_overlap(norm_a, norm_b):
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"{left_name} entry {a!r} overlaps with {right_name} entry {b!r}",
                )


def _validate_gateway_identifier(raw: Any, *, context: str) -> str:
    if not isinstance(raw, str) or not identifiers.is_valid_identifier(raw):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be a portable identifier")
    if raw.lower() in _RESERVED_GATEWAY_IDS:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: identifier {raw!r} is reserved")
    return raw


def _parse_bounded_float(raw: Any, *, context: str, minimum: float, maximum: float) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be a number")
    val = float(raw)
    if val != val or val < minimum or val > maximum:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: must be between {minimum} and {maximum}",
        )
    return val


def _parse_bounded_int(raw: Any, *, context: str, minimum: int, maximum: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an integer")
    if raw < minimum or raw > maximum:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: must be between {minimum} and {maximum}",
        )
    return raw


def validate_telemetry_sink_path(
    raw: Any,
    *,
    context: str = "gateway.telemetry_sink.path",
) -> str:
    """Validate a safe relative path under ``csk_home`` (no ``..``, not absolute, no symlinks/controls)."""
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: path must be a non-empty relative path string",
        )
    if _has_control_or_newline(raw) or raw.startswith(("~", "/", "\\")) or "\\" in raw or ":" in raw:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: path must be a safe relative path under csk_home",
        )
    if Path(raw).is_absolute() or not identifiers.is_valid_portable_path(raw):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: unsafe relative path {raw!r}",
        )
    return raw


@dataclass(frozen=True)
class GatewayRpmWindow:
    """Wall-clock RPM override window in the policy's IANA timezone (supports overnight wrap)."""

    name: str
    start: str
    end: str
    rpm: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name
            or len(self.name) > 128
            or _has_control_or_newline(self.name)
        ):
            raise GatewayConfigError(
                "gateway_config_invalid",
                "rpm_policy.windows.name: must be a non-empty string",
            )
        if not isinstance(self.start, str) or _HHMM_RE.fullmatch(self.start) is None:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"rpm_policy.windows[{self.name!r}].start: must match HH:MM (00:00..23:59)",
            )
        if not isinstance(self.end, str) or _HHMM_RE.fullmatch(self.end) is None:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"rpm_policy.windows[{self.name!r}].end: must match HH:MM (00:00..23:59)",
            )
        if isinstance(self.rpm, bool) or not isinstance(self.rpm, int) or self.rpm < 1 or self.rpm > 1_000_000:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"rpm_policy.windows[{self.name!r}].rpm: must be an integer between 1 and 1000000",
            )

    @property
    def start_minutes(self) -> int:
        hour_str, minute_str = self.start.split(":")
        return int(hour_str) * 60 + int(minute_str)

    @property
    def end_minutes(self) -> int:
        hour_str, minute_str = self.end.split(":")
        return int(hour_str) * 60 + int(minute_str)

    @property
    def wraps_midnight(self) -> bool:
        return self.start_minutes > self.end_minutes

    def matches_minute(self, minute_of_day: int) -> bool:
        """Return True if ``minute_of_day`` (0..1439) falls within ``[start, end)``."""
        start_m = self.start_minutes
        end_m = self.end_minutes
        if start_m == end_m:
            return True
        if start_m < end_m:
            return start_m <= minute_of_day < end_m
        return minute_of_day >= start_m or minute_of_day < end_m

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "start": self.start,
            "end": self.end,
            "rpm": int(self.rpm),
        }


_UTC_IANA_ALIASES: frozenset[str] = frozenset({"UTC", "Etc/UTC", "Etc/GMT", "GMT"})


def resolve_iana_timezone(tz_name: str) -> tzinfo:
    """Resolve an IANA timezone name, falling back to ``timezone.utc`` for UTC aliases when tzdata is absent."""
    if not isinstance(tz_name, str) or not tz_name or len(tz_name) > 128 or _has_control_or_newline(tz_name):
        raise GatewayConfigError(
            "gateway_config_invalid",
            "rpm_policy.tz: must be a valid IANA timezone name",
        )
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        if tz_name in _UTC_IANA_ALIASES:
            return timezone.utc
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"rpm_policy.tz: unknown IANA timezone {tz_name!r}",
        ) from exc
    except (KeyError, ValueError) as exc:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"rpm_policy.tz: unknown IANA timezone {tz_name!r}",
        ) from exc


@dataclass(frozen=True)
class GatewayRpmPolicy:
    """Closed RPM rate-limiting policy with IANA timezone windows and per-model overrides."""

    default_rpm: int
    tz: str = "UTC"
    windows: tuple[GatewayRpmWindow, ...] = ()
    per_model_rpm: dict[str, int] = field(default_factory=dict)
    on_limit: GatewayRpmOnLimit = "queue"
    max_queue_wait_ms: int = DEFAULT_RPM_MAX_QUEUE_WAIT_MS

    def __post_init__(self) -> None:
        if (
            isinstance(self.default_rpm, bool)
            or not isinstance(self.default_rpm, int)
            or self.default_rpm < 1
            or self.default_rpm > 1_000_000
        ):
            raise GatewayConfigError(
                "gateway_config_invalid",
                "rpm_policy.default_rpm: must be an integer between 1 and 1000000",
            )
        resolve_iana_timezone(self.tz)
        if self.on_limit not in {"queue", "refuse_429"}:
            raise GatewayConfigError(
                "gateway_config_invalid",
                "rpm_policy.on_limit: must be 'queue' or 'refuse_429'",
            )
        if (
            isinstance(self.max_queue_wait_ms, bool)
            or not isinstance(self.max_queue_wait_ms, int)
            or self.max_queue_wait_ms < 0
            or self.max_queue_wait_ms > 600_000
        ):
            raise GatewayConfigError(
                "gateway_config_invalid",
                "rpm_policy.max_queue_wait_ms: must be an integer between 0 and 600000",
            )
        for model_name, rpm_val in self.per_model_rpm.items():
            if (
                not isinstance(model_name, str)
                or not model_name
                or len(model_name) > 128
                or _has_control_or_newline(model_name)
            ):
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    "rpm_policy.per_model_rpm: model name must be a non-empty string (<= 128 chars)",
                )
            if isinstance(rpm_val, bool) or not isinstance(rpm_val, int) or rpm_val < 1 or rpm_val > 1_000_000:
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"rpm_policy.per_model_rpm[{model_name!r}]: must be an integer between 1 and 1000000",
                )

    def effective_rpm(
        self,
        *,
        now_utc: datetime | None = None,
        model: str | None = None,
    ) -> int:
        """Resolve effective RPM: ``per_model_rpm[model]`` > active window ``rpm`` > ``default_rpm``."""
        if model is not None and model in self.per_model_rpm:
            return self.per_model_rpm[model]
        if now_utc is None:
            dt_utc = datetime.now(timezone.utc)
        elif now_utc.tzinfo is None:
            dt_utc = now_utc.replace(tzinfo=timezone.utc)
        else:
            dt_utc = now_utc
        dt = dt_utc.astimezone(resolve_iana_timezone(self.tz))
        minute_of_day = dt.hour * 60 + dt.minute
        for win in self.windows:
            if win.matches_minute(minute_of_day):
                return win.rpm
        return self.default_rpm

    def to_dict(self) -> dict[str, Any]:
        return {
            "default_rpm": int(self.default_rpm),
            "tz": self.tz,
            "windows": [w.to_dict() for w in self.windows],
            "per_model_rpm": {k: int(v) for k, v in sorted(self.per_model_rpm.items())},
            "on_limit": self.on_limit,
            "max_queue_wait_ms": int(self.max_queue_wait_ms),
        }


@dataclass(frozen=True)
class GatewayTelemetrySink:
    """Closed metadata-only JSONL telemetry ledger configuration."""

    enabled: bool = False
    path: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise GatewayConfigError(
                "gateway_config_invalid",
                "telemetry_sink.enabled: must be a boolean",
            )
        if self.path is not None:
            validate_telemetry_sink_path(self.path, context="telemetry_sink.path")

    def effective_relative_path(self) -> str:
        return self.path if self.path is not None else DEFAULT_TELEMETRY_SINK_PATH

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"enabled": self.enabled}
        if self.path is not None:
            out["path"] = self.path
        return out


@dataclass(frozen=True)
class GatewayChainConfig:
    """Ordered, acyclic 1..4 hop gateway chain definition."""

    id: str
    hops: tuple[str, ...]
    description: str | None = None

    def __post_init__(self) -> None:
        _validate_gateway_identifier(self.id, context="network.chains.id")
        if not isinstance(self.hops, tuple) or not (1 <= len(self.hops) <= MAX_GATEWAY_CHAIN_HOPS):
            raise GatewayConfigError(
                "gateway_chain_invalid",
                f"network.chains.{self.id}.hops: must contain between 1 and {MAX_GATEWAY_CHAIN_HOPS} hops",
            )
        seen: set[str] = set()
        for idx, hop in enumerate(self.hops):
            valid_hop = _validate_gateway_identifier(hop, context=f"network.chains.{self.id}.hops[{idx}]")
            hop_lower = valid_hop.lower()
            if hop_lower in seen:
                raise GatewayConfigError(
                    "gateway_chain_cycle",
                    f"network.chains.{self.id}.hops: duplicate hop {valid_hop!r}",
                )
            seen.add(hop_lower)
        if self.description is not None:
            if (
                not isinstance(self.description, str)
                or len(self.description) > 1024
                or _has_control_or_newline(self.description)
            ):
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"network.chains.{self.id}.description: invalid description",
                )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"hops": list(self.hops)}
        if self.description is not None:
            out["description"] = self.description
        return out


@dataclass(frozen=True)
class GatewayAuthConfig:
    """Closed OAuth/static-secret auth injection configuration for a managed gateway (zero secrets)."""

    mode: GatewayAuthMode = "oauth_device"
    issuer: str = ""
    client_id: str = ""
    device_authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    revocation_endpoint: str | None = None
    audience: str | None = None
    scopes: tuple[str, ...] = ()
    inject_header: str = DEFAULT_AUTH_HEADER
    inject_prefix: str = DEFAULT_AUTH_PREFIX
    expected_subject: str | None = None
    swap_mode: GatewaySwapMode = "passthrough"
    prefix_headers: dict[str, str] = field(default_factory=dict)
    prefix_inject_prefixes: dict[str, str] = field(default_factory=dict)
    prefix_secret_keys: dict[str, str] = field(default_factory=dict)

    def effective_header_for_prefix(
        self,
        prefix: str | None = None,
        *,
        provider_key: str | None = None,
    ) -> tuple[str, str]:
        """Return ``(header_name, inject_prefix)`` for a prefix route or provider key."""
        matched_key: str | None = None
        for candidate in (prefix, provider_key):
            if candidate is not None and candidate in self.prefix_headers:
                matched_key = candidate
                break
        header = self.prefix_headers[matched_key] if matched_key is not None else self.inject_header
        for candidate in (matched_key, prefix, provider_key):
            if candidate is not None and candidate in self.prefix_inject_prefixes:
                return header, self.prefix_inject_prefixes[candidate]
        if matched_key is not None:
            hdr_lower = header.lower()
            if hdr_lower in {"x-api-key", "x-goog-api-key"}:
                return header, ""
            if hdr_lower == "authorization":
                return header, DEFAULT_AUTH_PREFIX
        return header, self.inject_prefix

    def secret_key_for_prefix(
        self,
        prefix: str | None = None,
        *,
        provider_key: str | None = None,
    ) -> str | None:
        """Return the configured non-secret lookup key for ``prefix`` / ``provider_key``, if any."""
        for candidate in (prefix, provider_key):
            if candidate is not None and candidate in self.prefix_secret_keys:
                return self.prefix_secret_keys[candidate]
        return provider_key

    def format_header_value(
        self,
        access_token: str,
        *,
        prefix: str | None = None,
        provider_key: str | None = None,
    ) -> str:
        """Format the injected upstream auth header value for ``access_token``."""
        _, value_prefix = self.effective_header_for_prefix(prefix, provider_key=provider_key)
        return f"{value_prefix}{access_token}"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "mode": self.mode,
            "inject_header": self.inject_header,
            "inject_prefix": self.inject_prefix,
        }
        if self.swap_mode != "passthrough":
            out["swap_mode"] = self.swap_mode
        if self.issuer:
            out["issuer"] = self.issuer
        if self.client_id:
            out["client_id"] = self.client_id
        if self.device_authorization_endpoint is not None:
            out["device_authorization_endpoint"] = self.device_authorization_endpoint
        if self.token_endpoint is not None:
            out["token_endpoint"] = self.token_endpoint
        if self.revocation_endpoint is not None:
            out["revocation_endpoint"] = self.revocation_endpoint
        if self.audience is not None:
            out["audience"] = self.audience
        if self.scopes:
            out["scopes"] = list(self.scopes)
        if self.expected_subject is not None:
            out["expected_subject"] = self.expected_subject
        if self.prefix_headers:
            out["prefix_headers"] = dict(sorted(self.prefix_headers.items()))
        if self.prefix_inject_prefixes:
            out["prefix_inject_prefixes"] = dict(sorted(self.prefix_inject_prefixes.items()))
        if self.prefix_secret_keys:
            out["prefix_secret_keys"] = dict(sorted(self.prefix_secret_keys.items()))
        return out


@dataclass(frozen=True)
class GatewayHealthProbeConfig:
    """Zone/health verification probe configuration."""

    path: str = "/health"
    field: str = "zone"
    expected_zone: str = ""
    timeout_seconds: int = 10

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "field": self.field,
            "expected_zone": self.expected_zone,
            "timeout_seconds": int(self.timeout_seconds),
        }


@dataclass(frozen=True)
class ConnectRelayConfig:
    """Closed configuration for the phase-split CONNECT relay (:p2 and :p2b)."""

    broker_url: str
    auth_username: str = "csk"
    zone_header: str | None = None
    zone_value: str | None = None
    require_zone_echo: bool = True
    login_allowed_hosts: tuple[str, ...] = ()
    run_allowed_hosts: tuple[str, ...] = ()
    blocked_hosts: tuple[str, ...] = ()
    gui_connect_allowed_hosts: tuple[str, ...] = ()
    internal_no_proxy_suffixes: tuple[str, ...] = ()
    unlisted_hosts: UnlistedHostsPolicy | None = None
    login_window_ttl_seconds: int = DEFAULT_LOGIN_WINDOW_TTL_SECONDS

    def __post_init__(self) -> None:
        if self.require_zone_echo and (not self.zone_header or not self.zone_value):
            raise GatewayConfigError(
                "gateway_config_invalid",
                "connect_relay: require_zone_echo=true requires both zone_header and zone_value",
            )

    def effective_unlisted_hosts(self, posture: str = "permissive") -> UnlistedHostsPolicy:
        """Return effective unlisted_hosts policy for ``posture`` (hardened forces refuse)."""
        if posture == "hardened":
            if self.unlisted_hosts == "upstream":
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    "connect_relay.unlisted_hosts='upstream' is forbidden in hardened posture",
                )
            return "refuse"
        return self.unlisted_hosts if self.unlisted_hosts is not None else "upstream"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "broker_url": self.broker_url,
            "auth_username": self.auth_username,
            "require_zone_echo": self.require_zone_echo,
            "login_window_ttl_seconds": self.login_window_ttl_seconds,
        }
        if self.zone_header is not None:
            out["zone_header"] = self.zone_header
        if self.zone_value is not None:
            out["zone_value"] = self.zone_value
        if self.login_allowed_hosts:
            out["login_allowed_hosts"] = list(self.login_allowed_hosts)
        if self.run_allowed_hosts:
            out["run_allowed_hosts"] = list(self.run_allowed_hosts)
        if self.blocked_hosts:
            out["blocked_hosts"] = list(self.blocked_hosts)
        if self.gui_connect_allowed_hosts:
            out["gui_connect_allowed_hosts"] = list(self.gui_connect_allowed_hosts)
        if self.internal_no_proxy_suffixes:
            out["internal_no_proxy_suffixes"] = list(self.internal_no_proxy_suffixes)
        if self.unlisted_hosts is not None:
            out["unlisted_hosts"] = self.unlisted_hosts
        return out


@dataclass(frozen=True)
class GatewayProfile:
    """Closed, validated network gateway profile (strictly secret-free)."""

    id: str
    url: str | None = None
    aliases: tuple[str, ...] = ()
    auth: GatewayAuthConfig = field(default_factory=lambda: GatewayAuthConfig(mode="none"))
    extra_headers: dict[str, str] = field(default_factory=dict)
    capability_header: str = DEFAULT_CAPABILITY_HEADER
    provider_prefixes: dict[str, str] = field(default_factory=dict)
    provider_upstream_map: dict[str, str] = field(default_factory=dict)
    blocked_agent_path_prefixes: tuple[str, ...] = ()
    ca_bundle_path: str | None = None
    upstream_proxy: str | None = None
    connect_relay: ConnectRelayConfig | None = None
    health_probe: GatewayHealthProbeConfig | None = None
    source: str | None = None
    template_ref: str | None = None
    template_digest: str | None = None
    keychain_namespace: str | None = None
    stream_idle_timeout_seconds: int = DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES
    driver: GatewayDriver = "managed-gateway"
    lifecycle: GatewayLifecycle = "per_session"
    rpm_policy: GatewayRpmPolicy | None = None
    telemetry_sink: GatewayTelemetrySink | None = None

    def __post_init__(self) -> None:
        if self.driver not in {"managed-gateway", "static-secret-gateway", "policy-proxy"}:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{self.id}.driver: unsupported driver {self.driver!r}",
            )
        if self.url is None and self.driver != "policy-proxy":
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{self.id}.url: null upstream URL is permitted only when driver='policy-proxy'",
            )
        if self.lifecycle not in {"per_session", "shared_pool"}:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{self.id}.lifecycle: must be 'per_session' or 'shared_pool'",
            )

    @property
    def upstream_base_url(self) -> str | None:
        return self.url

    @property
    def custody_tier(self) -> CustodyTier:
        return CUSTODY_TIER_TIER1

    @property
    def auth_header(self) -> str:
        return self.auth.inject_header

    @property
    def origin(self) -> str | None:
        if self.url is None:
            return None
        return url_origin(self.url)

    @property
    def connect_broker_origin(self) -> str | None:
        if self.connect_relay is None:
            return None
        return normalize_origin(
            url_origin(self.connect_relay.broker_url),
            field_name="connect_relay.broker_url",
        )

    @property
    def base_path(self) -> str:
        if self.url is None:
            return ""
        return urllib.parse.urlsplit(self.url).path

    def match_provider_prefix(self, request_path: str) -> tuple[str, str] | None:
        """Match ``request_path`` against ``provider_prefixes`` on full segment boundaries.

        Returns ``(provider_key, matched_prefix)`` for the longest matching prefix, or None.
        """
        best: tuple[str, str] | None = None
        for provider_key, prefix in self.provider_prefixes.items():
            if path_matches_segment_prefix(request_path, prefix):
                if best is None or len(prefix) > len(best[1]):
                    best = (provider_key, prefix)
        return best

    def is_blocked_agent_path(self, request_path: str) -> bool:
        """Return True if ``request_path`` matches any blocked agent path prefix on segment boundary."""
        lowered_path = request_path.lower()
        return any(
            path_matches_segment_prefix(lowered_path, prefix.lower())
            for prefix in self.blocked_agent_path_prefixes
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "url": self.url,
            "auth": self.auth.to_dict(),
        }
        if self.driver != "managed-gateway":
            out["driver"] = self.driver
        if self.aliases:
            out["aliases"] = list(self.aliases)
        if self.extra_headers:
            out["extra_headers"] = dict(sorted(self.extra_headers.items()))
        if self.capability_header != DEFAULT_CAPABILITY_HEADER:
            out["capability_header"] = self.capability_header
        if self.provider_prefixes:
            out["provider_prefixes"] = dict(sorted(self.provider_prefixes.items()))
        if self.provider_upstream_map:
            out["provider_upstream_map"] = dict(sorted(self.provider_upstream_map.items()))
        if self.blocked_agent_path_prefixes:
            out["blocked_agent_path_prefixes"] = list(self.blocked_agent_path_prefixes)
        if self.ca_bundle_path is not None:
            out["ca_bundle_path"] = self.ca_bundle_path
        if self.upstream_proxy is not None:
            out["upstream_proxy"] = self.upstream_proxy
        if self.connect_relay is not None:
            out["connect_relay"] = self.connect_relay.to_dict()
        if self.health_probe is not None:
            out["health_probe"] = self.health_probe.to_dict()
        if self.source is not None:
            out["source"] = self.source
        if self.template_ref is not None:
            out["template_ref"] = self.template_ref
        if self.template_digest is not None:
            out["template_digest"] = self.template_digest
        if self.keychain_namespace is not None:
            out["keychain_namespace"] = self.keychain_namespace
        if self.stream_idle_timeout_seconds != DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS:
            out["stream_idle_timeout_seconds"] = int(self.stream_idle_timeout_seconds)
        if self.max_header_bytes != DEFAULT_MAX_HEADER_BYTES:
            out["max_header_bytes"] = self.max_header_bytes
        if self.lifecycle != "per_session":
            out["lifecycle"] = self.lifecycle
        if self.rpm_policy is not None:
            out["rpm_policy"] = self.rpm_policy.to_dict()
        if self.telemetry_sink is not None:
            out["telemetry_sink"] = self.telemetry_sink.to_dict()
        return out


_AUTH_CONFIG_KEYS = frozenset(
    {
        "mode",
        "swap_mode",
        "issuer",
        "client_id",
        "device_authorization_endpoint",
        "token_endpoint",
        "revocation_endpoint",
        "audience",
        "scopes",
        "inject_header",
        "auth_header",
        "inject_prefix",
        "expected_subject",
        "prefix_headers",
        "prefix_inject_prefixes",
        "prefix_secret_keys",
    }
)

_RPM_WINDOW_KEYS = frozenset({"name", "start", "end", "rpm"})
_RPM_POLICY_KEYS = frozenset(
    {"default_rpm", "tz", "windows", "per_model_rpm", "on_limit", "max_queue_wait_ms"}
)
_TELEMETRY_SINK_KEYS = frozenset({"enabled", "path"})
_GATEWAY_CHAIN_KEYS = frozenset({"hops", "description"})

_HEALTH_PROBE_KEYS = frozenset({"path", "field", "expected_zone", "timeout_seconds"})

_CONNECT_RELAY_KEYS = frozenset(
    {
        "broker_url",
        "auth_username",
        "zone_header",
        "zone_value",
        "require_zone_echo",
        "login_allowed_hosts",
        "run_allowed_hosts",
        "blocked_hosts",
        "gui_connect_allowed_hosts",
        "internal_no_proxy_suffixes",
        "unlisted_hosts",
        "login_window_ttl_seconds",
    }
)

_GATEWAY_PROFILE_KEYS = frozenset(
    {
        "id",
        "driver",
        "url",
        "upstream_base_url",
        "aliases",
        "auth",
        "auth_header",
        "extra_headers",
        "capability_header",
        "provider_prefixes",
        "provider_upstream_map",
        "blocked_agent_path_prefixes",
        "ca_bundle_path",
        "upstream_proxy",
        "connect_relay",
        "health_probe",
        "source",
        "template_ref",
        "template_digest",
        "keychain_namespace",
        "stream_idle_timeout_seconds",
        "max_header_bytes",
        "lifecycle",
        "rpm_policy",
        "telemetry_sink",
    }
)


def _validate_proxy_url(raw: Any, *, context: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 2048:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: proxy URL must be a non-empty string")
    if _has_control_or_newline(raw) or any(ch.isspace() for ch in raw):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: proxy URL must not contain whitespace/controls")
    try:
        parsed = urllib.parse.urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: malformed proxy URL") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: proxy URL must be http(s) with host")
    if parsed.username is not None or parsed.password is not None:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: proxy URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: proxy URL must not contain query/fragment")
    return raw


def parse_rpm_policy(raw: Any, *, context: str = "gateway.rpm_policy") -> GatewayRpmPolicy:
    """Validate and parse a closed ``GatewayRpmPolicy``."""
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an object")
    _reject_unknown_keys(raw, _RPM_POLICY_KEYS, context)
    if "default_rpm" not in raw:
        raise GatewayConfigError("gateway_config_invalid", f"{context}.default_rpm: required")
    default_rpm = _parse_bounded_int(
        raw["default_rpm"],
        context=f"{context}.default_rpm",
        minimum=1,
        maximum=1_000_000,
    )
    tz_raw = raw.get("tz", "UTC")
    if not isinstance(tz_raw, str) or not tz_raw:
        raise GatewayConfigError("gateway_config_invalid", f"{context}.tz: must be a non-empty IANA timezone")
    windows_raw = raw.get("windows", [])
    if not isinstance(windows_raw, list) or len(windows_raw) > 64:
        raise GatewayConfigError("gateway_config_invalid", f"{context}.windows: must be a list (max 64)")
    windows: list[GatewayRpmWindow] = []
    for idx, win_raw in enumerate(windows_raw):
        wctx = f"{context}.windows[{idx}]"
        if not isinstance(win_raw, Mapping):
            raise GatewayConfigError("gateway_config_invalid", f"{wctx}: must be an object")
        _reject_unknown_keys(win_raw, _RPM_WINDOW_KEYS, wctx)
        for req_field in ("name", "start", "end", "rpm"):
            if req_field not in win_raw:
                raise GatewayConfigError("gateway_config_invalid", f"{wctx}.{req_field}: required")
        windows.append(
            GatewayRpmWindow(
                name=win_raw["name"],
                start=win_raw["start"],
                end=win_raw["end"],
                rpm=win_raw["rpm"],
            )
        )
    per_model_raw = raw.get("per_model_rpm", {})
    if not isinstance(per_model_raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"{context}.per_model_rpm: must be an object")
    per_model_rpm: dict[str, int] = {}
    for model_key, model_val in per_model_raw.items():
        if not isinstance(model_key, str) or not model_key or len(model_key) > 128 or _has_control_or_newline(model_key):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.per_model_rpm: invalid model key")
        per_model_rpm[model_key] = _parse_bounded_int(
            model_val,
            context=f"{context}.per_model_rpm[{model_key!r}]",
            minimum=1,
            maximum=1_000_000,
        )
    on_limit_raw = raw.get("on_limit", "queue")
    if on_limit_raw not in {"queue", "refuse_429"}:
        raise GatewayConfigError("gateway_config_invalid", f"{context}.on_limit: must be 'queue' or 'refuse_429'")
    on_limit: GatewayRpmOnLimit = on_limit_raw
    max_queue_wait_ms = _parse_bounded_int(
        raw.get("max_queue_wait_ms", DEFAULT_RPM_MAX_QUEUE_WAIT_MS),
        context=f"{context}.max_queue_wait_ms",
        minimum=0,
        maximum=600_000,
    )
    return GatewayRpmPolicy(
        default_rpm=default_rpm,
        tz=tz_raw,
        windows=tuple(windows),
        per_model_rpm=per_model_rpm,
        on_limit=on_limit,
        max_queue_wait_ms=max_queue_wait_ms,
    )


def parse_telemetry_sink(raw: Any, *, context: str = "gateway.telemetry_sink") -> GatewayTelemetrySink:
    """Validate and parse a closed ``GatewayTelemetrySink``."""
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an object")
    _reject_unknown_keys(raw, _TELEMETRY_SINK_KEYS, context)
    if "enabled" not in raw or not isinstance(raw["enabled"], bool):
        raise GatewayConfigError("gateway_config_invalid", f"{context}.enabled: required boolean")
    raw_path = raw.get("path")
    validated_path = (
        validate_telemetry_sink_path(raw_path, context=f"{context}.path")
        if raw_path is not None
        else None
    )
    return GatewayTelemetrySink(enabled=raw["enabled"], path=validated_path)


def parse_gateway_chain_config(
    chain_id: str,
    raw: Any,
    *,
    context: str | None = None,
) -> GatewayChainConfig:
    """Validate and parse a closed ``GatewayChainConfig``."""
    valid_id = _validate_gateway_identifier(chain_id, context="network.chains.id")
    ctx = context or f"network.chains.{valid_id}"
    if isinstance(raw, GatewayChainConfig):
        if raw.id != valid_id:
            raise GatewayConfigError(
                "gateway_chain_invalid",
                f"{ctx}: embedded chain id {raw.id!r} does not match key {valid_id!r}",
            )
        return raw
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_chain_invalid", f"{ctx}: must be an object")
    _reject_unknown_keys(raw, _GATEWAY_CHAIN_KEYS, ctx)
    hops_raw = raw.get("hops")
    if not isinstance(hops_raw, list) or not (1 <= len(hops_raw) <= MAX_GATEWAY_CHAIN_HOPS):
        raise GatewayConfigError(
            "gateway_chain_invalid",
            f"{ctx}.hops: must be a list of 1 to {MAX_GATEWAY_CHAIN_HOPS} gateway identifiers",
        )
    hops: list[str] = []
    for idx, item in enumerate(hops_raw):
        hops.append(_validate_gateway_identifier(item, context=f"{ctx}.hops[{idx}]"))
    description = raw.get("description")
    if description is not None and not isinstance(description, str):
        raise GatewayConfigError("gateway_config_invalid", f"{ctx}.description: must be a string")
    return GatewayChainConfig(id=valid_id, hops=tuple(hops), description=description)


def _validate_prefix_map_key(raw_key: Any, *, context: str) -> str:
    if not isinstance(raw_key, str) or not raw_key:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: key must be a non-empty string")
    if raw_key.startswith("/"):
        if raw_key == "/":
            return "/"
        return validate_path_prefix(raw_key, context=context)
    if not identifiers.is_valid_identifier(raw_key):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: key {raw_key!r} must be a path prefix or portable identifier",
        )
    return raw_key


def parse_gateway_auth_config(
    raw: Any,
    *,
    top_level_auth_header: Any = None,
    capability_header: str = DEFAULT_CAPABILITY_HEADER,
    context: str = "gateway.auth",
    default_mode: GatewayAuthMode | None = None,
) -> GatewayAuthConfig:
    """Validate and parse a closed ``GatewayAuthConfig``."""
    if raw is None:
        raw_map: dict[str, Any] = {}
        mode_default: GatewayAuthMode = "none" if default_mode is None else default_mode
    elif isinstance(raw, Mapping):
        _reject_unknown_keys(raw, _AUTH_CONFIG_KEYS, context)
        raw_map = dict(raw)
        mode_default = "oauth_device" if default_mode is None else default_mode
    else:
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an object")

    mode_raw = raw_map.get("mode", mode_default)
    if mode_raw not in {"oauth_device", "none", "static_secret"}:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}.mode: must be 'oauth_device', 'static_secret', or 'none'",
        )
    mode: GatewayAuthMode = mode_raw

    swap_mode_raw = raw_map.get("swap_mode", "passthrough")
    if swap_mode_raw not in {"passthrough", "brokered_placeholder"}:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}.swap_mode: must be 'passthrough' or 'brokered_placeholder'",
        )
    swap_mode: GatewaySwapMode = swap_mode_raw
    allow_vendor_auth = swap_mode == "brokered_placeholder"

    raw_inject = raw_map.get("inject_header")
    raw_alias_hdr = raw_map.get("auth_header")
    candidates = [v for v in (raw_inject, raw_alias_hdr, top_level_auth_header) if v is not None]
    if len(candidates) > 1 and len({str(v).lower() for v in candidates}) > 1:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: conflicting auth_header / inject_header values",
        )
    chosen_header = candidates[0] if candidates else DEFAULT_AUTH_HEADER
    inject_header = validate_header_name(
        chosen_header,
        context=f"{context}.inject_header",
        capability_header=capability_header,
        allow_vendor_auth=allow_vendor_auth,
    )

    if "inject_prefix" in raw_map and raw_map["inject_prefix"] is not None:
        inject_prefix_raw = raw_map["inject_prefix"]
    elif inject_header.lower() in {"x-api-key", "x-goog-api-key"}:
        inject_prefix_raw = ""
    else:
        inject_prefix_raw = DEFAULT_AUTH_PREFIX
    inject_prefix = validate_header_value(
        inject_prefix_raw,
        context=f"{context}.inject_prefix",
        allow_empty=True,
    )

    prefix_headers: dict[str, str] = {}
    prefix_headers_raw = raw_map.get("prefix_headers")
    if prefix_headers_raw is not None:
        if not isinstance(prefix_headers_raw, Mapping):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.prefix_headers: must be an object")
        for pk, hdr in prefix_headers_raw.items():
            norm_pk = _validate_prefix_map_key(pk, context=f"{context}.prefix_headers")
            prefix_headers[norm_pk] = validate_header_name(
                hdr,
                context=f"{context}.prefix_headers[{norm_pk!r}]",
                capability_header=capability_header,
                allow_vendor_auth=allow_vendor_auth,
            )

    prefix_inject_prefixes: dict[str, str] = {}
    prefix_inject_raw = raw_map.get("prefix_inject_prefixes")
    if prefix_inject_raw is not None:
        if not isinstance(prefix_inject_raw, Mapping):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.prefix_inject_prefixes: must be an object")
        for pk, pfx_val in prefix_inject_raw.items():
            norm_pk = _validate_prefix_map_key(pk, context=f"{context}.prefix_inject_prefixes")
            prefix_inject_prefixes[norm_pk] = validate_header_value(
                pfx_val,
                context=f"{context}.prefix_inject_prefixes[{norm_pk!r}]",
                allow_empty=True,
            )

    prefix_secret_keys: dict[str, str] = {}
    prefix_secret_raw = raw_map.get("prefix_secret_keys")
    if prefix_secret_raw is not None:
        if not isinstance(prefix_secret_raw, Mapping):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.prefix_secret_keys: must be an object")
        for pk, sec_key in prefix_secret_raw.items():
            norm_pk = _validate_prefix_map_key(pk, context=f"{context}.prefix_secret_keys")
            if not isinstance(sec_key, str) or not identifiers.is_valid_identifier(sec_key):
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"{context}.prefix_secret_keys[{norm_pk!r}]: must be a portable identifier",
                )
            prefix_secret_keys[norm_pk] = sec_key

    issuer = ""
    client_id = ""
    device_ep: str | None = None
    token_ep: str | None = None
    revocation_ep: str | None = None
    audience: str | None = None
    scopes: tuple[str, ...] = ()
    expected_subject: str | None = None

    if "issuer" in raw_map and raw_map["issuer"] is not None:
        issuer = normalize_gateway_url(raw_map["issuer"], field_name=f"{context}.issuer")
    if "client_id" in raw_map and raw_map["client_id"] is not None:
        cid = raw_map["client_id"]
        if not isinstance(cid, str) or not cid or len(cid) > 256 or _has_control_or_newline(cid) or any(ch.isspace() for ch in cid):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.client_id: invalid client_id")
        client_id = cid
    if "device_authorization_endpoint" in raw_map and raw_map["device_authorization_endpoint"] is not None:
        device_ep = normalize_gateway_url(
            raw_map["device_authorization_endpoint"],
            field_name=f"{context}.device_authorization_endpoint",
        )
    if "token_endpoint" in raw_map and raw_map["token_endpoint"] is not None:
        token_ep = normalize_gateway_url(
            raw_map["token_endpoint"],
            field_name=f"{context}.token_endpoint",
        )
    if "revocation_endpoint" in raw_map and raw_map["revocation_endpoint"] is not None:
        revocation_ep = normalize_gateway_url(
            raw_map["revocation_endpoint"],
            field_name=f"{context}.revocation_endpoint",
        )
    if "audience" in raw_map and raw_map["audience"] is not None:
        aud = raw_map["audience"]
        if not isinstance(aud, str) or not aud or len(aud) > 512 or _has_control_or_newline(aud):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.audience: invalid audience")
        audience = aud
    if "scopes" in raw_map and raw_map["scopes"] is not None:
        raw_scopes = raw_map["scopes"]
        if not isinstance(raw_scopes, list) or not all(
            isinstance(s, str) and s and len(s) <= 256 and not _has_control_or_newline(s) and not any(ch.isspace() for ch in s)
            for s in raw_scopes
        ):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.scopes: must be a list of scope tokens")
        if len(set(raw_scopes)) != len(raw_scopes):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.scopes: duplicate scope")
        scopes = tuple(raw_scopes)
    if "expected_subject" in raw_map and raw_map["expected_subject"] is not None:
        sub = raw_map["expected_subject"]
        if not isinstance(sub, str) or not sub or len(sub) > 512 or _has_control_or_newline(sub):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.expected_subject: invalid subject")
        expected_subject = sub

    if mode == "oauth_device" and (not issuer or not client_id):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: oauth_device mode requires both 'issuer' and 'client_id'",
        )

    return GatewayAuthConfig(
        mode=mode,
        issuer=issuer,
        client_id=client_id,
        device_authorization_endpoint=device_ep,
        token_endpoint=token_ep,
        revocation_endpoint=revocation_ep,
        audience=audience,
        scopes=scopes,
        inject_header=inject_header,
        inject_prefix=inject_prefix,
        expected_subject=expected_subject,
        swap_mode=swap_mode,
        prefix_headers=prefix_headers,
        prefix_inject_prefixes=prefix_inject_prefixes,
        prefix_secret_keys=prefix_secret_keys,
    )


def parse_health_probe_config(raw: Any, *, context: str = "gateway.health_probe") -> GatewayHealthProbeConfig:
    """Validate and parse ``GatewayHealthProbeConfig``."""
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an object")
    _reject_unknown_keys(raw, _HEALTH_PROBE_KEYS, context)
    path = validate_path_prefix(raw.get("path", "/health"), context=f"{context}.path")
    field_name = raw.get("field", "zone")
    if (
        not isinstance(field_name, str)
        or not field_name
        or len(field_name) > 256
        or _has_control_or_newline(field_name)
        or any(not seg for seg in field_name.split("."))
    ):
        raise GatewayConfigError("gateway_config_invalid", f"{context}.field: must be a non-empty JSON field name")
    expected_zone = raw.get("expected_zone")
    if (
        not isinstance(expected_zone, str)
        or not expected_zone
        or len(expected_zone) > 256
        or _has_control_or_newline(expected_zone)
    ):
        raise GatewayConfigError("gateway_config_invalid", f"{context}.expected_zone: must be a non-empty string")
    timeout_seconds = _parse_bounded_int(
        raw.get("timeout_seconds", 10),
        context=f"{context}.timeout_seconds",
        minimum=1,
        maximum=60,
    )
    return GatewayHealthProbeConfig(
        path=path,
        field=field_name,
        expected_zone=expected_zone,
        timeout_seconds=timeout_seconds,
    )


def parse_connect_relay_config(
    raw: Any,
    *,
    posture: str = "permissive",
    capability_header: str = DEFAULT_CAPABILITY_HEADER,
    context: str = "gateway.connect_relay",
) -> ConnectRelayConfig:
    """Validate and parse a closed ``ConnectRelayConfig``."""
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"{context}: must be an object")
    _reject_unknown_keys(raw, _CONNECT_RELAY_KEYS, context)
    broker_url = normalize_gateway_url(raw.get("broker_url"), field_name=f"{context}.broker_url")
    auth_username = raw.get("auth_username", "csk")
    if (
        not isinstance(auth_username, str)
        or not auth_username
        or len(auth_username) > 128
        or ":" in auth_username
        or _has_control_or_newline(auth_username)
        or any(ch.isspace() for ch in auth_username)
    ):
        raise GatewayConfigError("gateway_config_invalid", f"{context}.auth_username: invalid username")

    zone_header_raw = raw.get("zone_header")
    zone_value_raw = raw.get("zone_value")
    zone_header: str | None = None
    zone_value: str | None = None
    if zone_header_raw is not None:
        zone_header = validate_header_name(
            zone_header_raw,
            context=f"{context}.zone_header",
            capability_header=capability_header,
        )
        zone_value = validate_header_value(zone_value_raw, context=f"{context}.zone_value")
    elif zone_value_raw is not None:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: zone_value requires zone_header",
        )

    if "require_zone_echo" in raw and raw["require_zone_echo"] is not None:
        raw_require_echo = raw["require_zone_echo"]
        if not isinstance(raw_require_echo, bool):
            raise GatewayConfigError("gateway_config_invalid", f"{context}.require_zone_echo: must be a boolean")
        require_zone_echo = raw_require_echo
    else:
        require_zone_echo = True

    if require_zone_echo and (zone_header is None or zone_value is None):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"{context}: require_zone_echo=true requires both zone_header and zone_value",
        )

    login_allowed = _validate_host_rule_list(
        raw.get("login_allowed_hosts"),
        context=f"{context}.login_allowed_hosts",
        allow_wildcard_star=False,
    )
    run_allowed = _validate_host_rule_list(
        raw.get("run_allowed_hosts"),
        context=f"{context}.run_allowed_hosts",
        allow_wildcard_star=False,
    )
    blocked_user = _validate_host_rule_list(
        raw.get("blocked_hosts"),
        context=f"{context}.blocked_hosts",
        allow_wildcard_star=False,
    )
    blocked_merged: list[str] = list(blocked_user)
    seen_blocked = set(blocked_merged)
    for default_blocked in DEFAULT_CLI_BLOCKED_HOSTS:
        if default_blocked not in seen_blocked:
            seen_blocked.add(default_blocked)
            blocked_merged.append(default_blocked)
    blocked = tuple(blocked_merged)
    gui_allowed = _validate_host_rule_list(
        raw.get("gui_connect_allowed_hosts"),
        context=f"{context}.gui_connect_allowed_hosts",
        allow_wildcard_star=False,
    )
    no_proxy_suffixes = _validate_host_rule_list(
        raw.get("internal_no_proxy_suffixes"),
        context=f"{context}.internal_no_proxy_suffixes",
        allow_wildcard_star=False,
    )

    _assert_disjoint_host_lists(run_allowed, "run_allowed_hosts", blocked, "blocked_hosts")
    _assert_disjoint_host_lists(no_proxy_suffixes, "internal_no_proxy_suffixes", blocked, "blocked_hosts")
    _assert_disjoint_host_lists(no_proxy_suffixes, "internal_no_proxy_suffixes", run_allowed, "run_allowed_hosts")
    _assert_disjoint_host_lists(no_proxy_suffixes, "internal_no_proxy_suffixes", login_allowed, "login_allowed_hosts")
    _assert_disjoint_host_lists(no_proxy_suffixes, "internal_no_proxy_suffixes", gui_allowed, "gui_connect_allowed_hosts")

    unlisted_raw = raw.get("unlisted_hosts")
    unlisted: UnlistedHostsPolicy | None = None
    if unlisted_raw is not None:
        if unlisted_raw not in {"upstream", "refuse"}:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"{context}.unlisted_hosts: must be 'upstream' or 'refuse'",
            )
        unlisted = unlisted_raw
        if posture == "hardened" and unlisted == "upstream":
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"{context}.unlisted_hosts='upstream' is forbidden in hardened posture",
            )

    ttl = _parse_bounded_int(
        raw.get("login_window_ttl_seconds", DEFAULT_LOGIN_WINDOW_TTL_SECONDS),
        context=f"{context}.login_window_ttl_seconds",
        minimum=30,
        maximum=3600,
    )

    return ConnectRelayConfig(
        broker_url=broker_url,
        auth_username=auth_username,
        zone_header=zone_header,
        zone_value=zone_value,
        require_zone_echo=require_zone_echo,
        login_allowed_hosts=login_allowed,
        run_allowed_hosts=run_allowed,
        blocked_hosts=blocked,
        gui_connect_allowed_hosts=gui_allowed,
        internal_no_proxy_suffixes=no_proxy_suffixes,
        unlisted_hosts=unlisted,
        login_window_ttl_seconds=ttl,
    )


def _read_system_policy_gateways() -> dict[str, Any]:
    """Read verified System Policy ``network.gateways`` mapping (empty dict if absent or untrusted)."""
    try:
        sys_path = config.system_config_path()
        config.verify_system_config_custody(sys_path)
        sys_doc = config._read_config_object(sys_path, "system")
    except (OSError, config.ConfigError):
        return {}
    if not isinstance(sys_doc, Mapping):
        return {}
    sys_net = sys_doc.get("network")
    if not isinstance(sys_net, Mapping):
        return {}
    sys_gws = sys_net.get("gateways")
    return dict(sys_gws) if isinstance(sys_gws, Mapping) else {}


def _is_ca_bundle_authorized_by_system_policy(gw_id: str, ca_bundle_path: str) -> bool:
    """Return True iff the live verified System Policy configures this exact ``ca_bundle_path`` for ``gw_id``."""
    sys_gws = _read_system_policy_gateways()
    raw_sys_gw = sys_gws.get(gw_id)
    if not isinstance(raw_sys_gw, Mapping):
        return False
    return raw_sys_gw.get("ca_bundle_path") == ca_bundle_path


def parse_gateway_profile(
    gateway_id: str,
    raw: Any,
    *,
    posture: str = "permissive",
    from_system_policy: bool | None = None,
) -> GatewayProfile:
    """Validate and parse a closed ``GatewayProfile`` from a config dict."""
    gw_id = _validate_gateway_identifier(gateway_id, context="gateway.id")
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}: must be an object")
    _reject_unknown_keys(raw, _GATEWAY_PROFILE_KEYS, f"gateways.{gw_id}")
    if "id" in raw and raw["id"] is not None and raw["id"] != gw_id:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}: embedded 'id' does not match gateway key",
        )

    driver_raw = raw.get("driver", "managed-gateway")
    if driver_raw not in {"managed-gateway", "static-secret-gateway", "policy-proxy"}:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.driver: must be 'managed-gateway', 'static-secret-gateway', or 'policy-proxy'",
        )
    driver: GatewayDriver = driver_raw

    has_url = "url" in raw
    has_upstream_url = "upstream_base_url" in raw
    raw_url = raw.get("url")
    raw_upstream_url = raw.get("upstream_base_url")
    if driver != "policy-proxy":
        if has_url and raw_url is None:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.url: null is permitted only when driver='policy-proxy'",
            )
        if has_upstream_url and raw_upstream_url is None:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.upstream_base_url: null is permitted only when driver='policy-proxy'",
            )
    url: str | None
    if raw_url is None and raw_upstream_url is None:
        if driver == "policy-proxy":
            url = None
        else:
            url = normalize_gateway_url(None, field_name=f"gateways.{gw_id}.url")
    elif raw_url is not None and raw_upstream_url is not None:
        norm_url = normalize_gateway_url(raw_url, field_name=f"gateways.{gw_id}.url")
        norm_upstream = normalize_gateway_url(
            raw_upstream_url, field_name=f"gateways.{gw_id}.upstream_base_url"
        )
        if norm_url != norm_upstream:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}: conflicting 'url' and 'upstream_base_url' values",
            )
        url = norm_url
    elif raw_url is not None:
        url = normalize_gateway_url(raw_url, field_name=f"gateways.{gw_id}.url")
    else:
        url = normalize_gateway_url(raw_upstream_url, field_name=f"gateways.{gw_id}.upstream_base_url")

    cap_raw = raw.get("capability_header", DEFAULT_CAPABILITY_HEADER)
    if not isinstance(cap_raw, str) or not _HEADER_NAME_RE.fullmatch(cap_raw):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.capability_header: invalid HTTP header name",
        )
    cap_lower = cap_raw.lower()
    if (
        cap_lower != DEFAULT_CAPABILITY_HEADER.lower()
        and (
            cap_lower in FORBIDDEN_HEADER_NAMES
            or cap_lower.startswith(("proxy-", "x-forwarded-", "sec-fetch-"))
        )
    ):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.capability_header: forbidden header name {cap_raw!r}",
        )
    capability_header = cap_raw

    aliases_raw = raw.get("aliases", [])
    if not isinstance(aliases_raw, list):
        raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}.aliases: must be a list")
    aliases: list[str] = []
    seen_aliases_lower: set[str] = {gw_id.lower()}
    for idx, item in enumerate(aliases_raw):
        alias = _validate_gateway_identifier(item, context=f"gateways.{gw_id}.aliases[{idx}]")
        alias_lower = alias.lower()
        if alias_lower in seen_aliases_lower:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.aliases: duplicate name or alias {alias!r}",
            )
        seen_aliases_lower.add(alias_lower)
        aliases.append(alias)

    auth_default_mode: GatewayAuthMode | None = (
        "static_secret"
        if driver == "static-secret-gateway"
        else ("none" if driver == "policy-proxy" else None)
    )
    auth = parse_gateway_auth_config(
        raw.get("auth"),
        top_level_auth_header=raw.get("auth_header"),
        capability_header=capability_header,
        context=f"gateways.{gw_id}.auth",
        default_mode=auth_default_mode,
    )
    if driver == "static-secret-gateway" and auth.mode == "oauth_device":
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.auth.mode: static-secret-gateway does not support 'oauth_device'",
        )

    extra_raw = raw.get("extra_headers", {})
    if not isinstance(extra_raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}.extra_headers: must be an object")
    extra_headers: dict[str, str] = {}
    seen_extra_lower: set[str] = set()
    auth_headers_lower: set[str] = {auth.inject_header.lower()} | {
        hdr.lower() for hdr in auth.prefix_headers.values()
    }
    for hk, hv in extra_raw.items():
        valid_k = validate_header_name(
            hk,
            context=f"gateways.{gw_id}.extra_headers",
            capability_header=capability_header,
            allow_vendor_auth=False,
        )
        kl = valid_k.lower()
        if kl in seen_extra_lower:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.extra_headers: duplicate case-insensitive header {valid_k!r}",
            )
        if kl in auth_headers_lower:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.extra_headers: header {valid_k!r} collides with auth_header",
            )
        valid_v = validate_header_value(hv, context=f"gateways.{gw_id}.extra_headers.{valid_k}")
        seen_extra_lower.add(kl)
        extra_headers[valid_k] = valid_v

    prefixes_raw = raw.get("provider_prefixes", {})
    if not isinstance(prefixes_raw, Mapping):
        raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}.provider_prefixes: must be an object")
    provider_prefixes: dict[str, str] = {}
    seen_prefix_values: dict[str, str] = {}
    for pk, pv in prefixes_raw.items():
        if not isinstance(pk, str) or not identifiers.is_valid_identifier(pk):
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.provider_prefixes: provider key {pk!r} must be a portable identifier",
            )
        norm_pv = validate_path_prefix(
            pv, context=f"gateways.{gw_id}.provider_prefixes.{pk}"
        )
        pv_lower = norm_pv.lower()
        if pv_lower in seen_prefix_values:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.provider_prefixes: duplicate prefix {norm_pv!r} "
                f"assigned to both {seen_prefix_values[pv_lower]!r} and {pk!r}",
            )
        seen_prefix_values[pv_lower] = pk
        provider_prefixes[pk] = norm_pv

    upstream_map_raw = raw.get("provider_upstream_map", {})
    if not isinstance(upstream_map_raw, Mapping):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.provider_upstream_map: must be an object",
        )
    provider_upstream_map: dict[str, str] = {}
    for ext_url, target_prefix in upstream_map_raw.items():
        norm_ext = normalize_gateway_url(ext_url, field_name=f"gateways.{gw_id}.provider_upstream_map key")
        norm_prefix = validate_path_prefix(
            target_prefix, context=f"gateways.{gw_id}.provider_upstream_map[{norm_ext}]"
        )
        if provider_prefixes and norm_prefix not in provider_prefixes.values():
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.provider_upstream_map: prefix {norm_prefix!r} is not declared in provider_prefixes",
            )
        provider_upstream_map[norm_ext] = norm_prefix

    blocked_paths_raw = raw.get("blocked_agent_path_prefixes", [])
    if not isinstance(blocked_paths_raw, list):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.blocked_agent_path_prefixes: must be a list",
        )
    blocked_paths: list[str] = []
    seen_blocked_paths: set[str] = set()
    for idx, bp in enumerate(blocked_paths_raw):
        norm_bp = validate_path_prefix(bp, context=f"gateways.{gw_id}.blocked_agent_path_prefixes[{idx}]")
        if norm_bp in seen_blocked_paths:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.blocked_agent_path_prefixes: duplicate prefix {norm_bp!r}",
            )
        seen_blocked_paths.add(norm_bp)
        blocked_paths.append(norm_bp)

    ca_bundle_raw = raw.get("ca_bundle_path")
    ca_bundle_path: str | None = None
    if ca_bundle_raw is not None:
        if not isinstance(ca_bundle_raw, str) or not ca_bundle_raw or len(ca_bundle_raw) > 4096 or _has_control_or_newline(ca_bundle_raw):
            raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}.ca_bundle_path: invalid path")
        if posture == "hardened":
            allowed_ca = (
                from_system_policy
                if from_system_policy is not None
                else _is_ca_bundle_authorized_by_system_policy(gw_id, ca_bundle_raw)
            )
            if not allowed_ca:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"gateways.{gw_id}.ca_bundle_path: user-layer ca_bundle_path is forbidden in hardened posture",
                )
        ca_bundle_path = ca_bundle_raw

    upstream_proxy_raw = raw.get("upstream_proxy")
    upstream_proxy: str | None = None
    if upstream_proxy_raw is not None:
        upstream_proxy = _validate_proxy_url(upstream_proxy_raw, context=f"gateways.{gw_id}.upstream_proxy")

    connect_relay: ConnectRelayConfig | None = None
    if raw.get("connect_relay") is not None:
        connect_relay = parse_connect_relay_config(
            raw["connect_relay"],
            posture=posture,
            capability_header=capability_header,
            context=f"gateways.{gw_id}.connect_relay",
        )

    health_probe: GatewayHealthProbeConfig | None = None
    if raw.get("health_probe") is not None:
        health_probe = parse_health_probe_config(
            raw["health_probe"],
            context=f"gateways.{gw_id}.health_probe",
        )

    def _opt_str(key: str, max_len: int = 512) -> str | None:
        val = raw.get(key)
        if val is None:
            return None
        if not isinstance(val, str) or not val or len(val) > max_len or _has_control_or_newline(val):
            raise GatewayConfigError("gateway_config_invalid", f"gateways.{gw_id}.{key}: invalid string")
        return val

    source = _opt_str("source")
    template_ref = _opt_str("template_ref")
    template_digest = _opt_str("template_digest")
    keychain_ns = raw.get("keychain_namespace")
    if keychain_ns is not None:
        if not isinstance(keychain_ns, str) or not identifiers.is_valid_identifier(keychain_ns):
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateways.{gw_id}.keychain_namespace: must be a portable identifier",
            )

    stream_idle = _parse_bounded_int(
        raw.get("stream_idle_timeout_seconds", DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS),
        context=f"gateways.{gw_id}.stream_idle_timeout_seconds",
        minimum=5,
        maximum=3600,
    )
    max_hdr = _parse_bounded_int(
        raw.get("max_header_bytes", DEFAULT_MAX_HEADER_BYTES),
        context=f"gateways.{gw_id}.max_header_bytes",
        minimum=MIN_MAX_HEADER_BYTES,
        maximum=MAX_MAX_HEADER_BYTES,
    )

    lifecycle_raw = raw.get("lifecycle", "per_session")
    if lifecycle_raw not in {"per_session", "shared_pool"}:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateways.{gw_id}.lifecycle: must be 'per_session' or 'shared_pool'",
        )
    lifecycle: GatewayLifecycle = lifecycle_raw

    rpm_policy: GatewayRpmPolicy | None = None
    if raw.get("rpm_policy") is not None:
        rpm_policy = parse_rpm_policy(
            raw["rpm_policy"],
            context=f"gateways.{gw_id}.rpm_policy",
        )

    telemetry_sink: GatewayTelemetrySink | None = None
    if raw.get("telemetry_sink") is not None:
        telemetry_sink = parse_telemetry_sink(
            raw["telemetry_sink"],
            context=f"gateways.{gw_id}.telemetry_sink",
        )

    return GatewayProfile(
        id=gw_id,
        url=url,
        aliases=tuple(aliases),
        auth=auth,
        extra_headers=extra_headers,
        capability_header=capability_header,
        provider_prefixes=provider_prefixes,
        provider_upstream_map=provider_upstream_map,
        blocked_agent_path_prefixes=tuple(blocked_paths),
        ca_bundle_path=ca_bundle_path,
        upstream_proxy=upstream_proxy,
        connect_relay=connect_relay,
        health_probe=health_probe,
        source=source,
        template_ref=template_ref,
        template_digest=template_digest,
        keychain_namespace=keychain_ns,
        stream_idle_timeout_seconds=stream_idle,
        max_header_bytes=max_hdr,
        driver=driver,
        lifecycle=lifecycle,
        rpm_policy=rpm_policy,
        telemetry_sink=telemetry_sink,
    )


def validate_gateway_layer(
    gateways_raw: Mapping[str, Any],
    aliases_raw: Mapping[str, str] | None = None,
    *,
    posture: str = "permissive",
    require_alias_targets: bool = True,
    from_system_policy: bool | None = None,
    system_gateways: Mapping[str, Any] | None = None,
) -> tuple[dict[str, GatewayProfile], dict[str, str]]:
    """Parse all gateways in one config layer and enforce unique case-insensitive ``name ∪ aliases``.

    Returns ``(profiles_by_id, alias_to_id_map)``.
    """
    profiles: dict[str, GatewayProfile] = {}
    owner_by_name_lower: dict[str, str] = {}
    alias_to_id: dict[str, str] = {}

    for gw_id, gw_raw in gateways_raw.items():
        gw_from_sys = from_system_policy
        if gw_from_sys is None and system_gateways is not None:
            sys_entry = system_gateways.get(gw_id)
            gw_from_sys = (
                isinstance(sys_entry, Mapping)
                and isinstance(gw_raw, Mapping)
                and gw_raw.get("ca_bundle_path") == sys_entry.get("ca_bundle_path")
            )
        profile = parse_gateway_profile(
            gw_id,
            gw_raw,
            posture=posture,
            from_system_policy=gw_from_sys,
        )
        id_lower = profile.id.lower()
        if id_lower in owner_by_name_lower:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"gateway name {profile.id!r} collides case-insensitively with {owner_by_name_lower[id_lower]!r}",
            )
        owner_by_name_lower[id_lower] = profile.id
        for al in profile.aliases:
            al_lower = al.lower()
            if al_lower in owner_by_name_lower:
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"gateway alias {al!r} on {profile.id!r} collides with {owner_by_name_lower[al_lower]!r}",
                )
            owner_by_name_lower[al_lower] = profile.id
            alias_to_id[al] = profile.id
        profiles[profile.id] = profile

    if aliases_raw:
        for alias_key, target_id in aliases_raw.items():
            valid_alias = _validate_gateway_identifier(alias_key, context="network.gateway_aliases")
            valid_target = _validate_gateway_identifier(target_id, context=f"network.gateway_aliases.{valid_alias}")
            al_lower = valid_alias.lower()
            if al_lower == valid_target.lower():
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"gateway alias {valid_alias!r} must not reference itself",
                )
            if al_lower in owner_by_name_lower:
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"gateway alias {valid_alias!r} collides with existing name/alias for {owner_by_name_lower[al_lower]!r}",
                )
            if require_alias_targets and valid_target not in profiles:
                raise GatewayConfigError(
                    "gateway_unknown",
                    f"gateway alias {valid_alias!r} targets unknown gateway {valid_target!r}",
                )
            owner_by_name_lower[al_lower] = valid_target
            alias_to_id[valid_alias] = valid_target

    return profiles, alias_to_id


def validate_gateway_chains(
    chains_raw: Mapping[str, Any] | None,
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str] | None = None,
    *,
    require_hop_targets: bool = True,
) -> dict[str, GatewayChainConfig]:
    """Validate ``network.chains`` and refuse chain ID collisions with gateway IDs/aliases."""
    if not chains_raw:
        return {}

    reserved_gateway_names: set[str] = {name.lower() for name in profiles}
    for prof in profiles.values():
        for al in prof.aliases:
            reserved_gateway_names.add(al.lower())
    if aliases:
        for al_key in aliases:
            reserved_gateway_names.add(al_key.lower())

    chains: dict[str, GatewayChainConfig] = {}
    seen_chains_lower: dict[str, str] = {}
    all_chain_ids_lower: set[str] = {str(cid).lower() for cid in chains_raw if isinstance(cid, str)}

    for chain_id, raw_chain in chains_raw.items():
        chain = parse_gateway_chain_config(chain_id, raw_chain)
        cid_lower = chain.id.lower()
        if cid_lower in reserved_gateway_names:
            raise GatewayConfigError(
                "gateway_chain_invalid",
                f"network.chains.{chain.id}: chain ID collides with a gateway ID or alias",
            )
        if cid_lower in seen_chains_lower:
            raise GatewayConfigError(
                "gateway_chain_invalid",
                f"network.chains.{chain.id}: chain ID collides case-insensitively with {seen_chains_lower[cid_lower]!r}",
            )
        seen_chains_lower[cid_lower] = chain.id

        for hop_ref in chain.hops:
            if hop_ref.lower() == cid_lower:
                raise GatewayConfigError(
                    "gateway_chain_cycle",
                    f"network.chains.{chain.id}: chain cannot reference itself ({hop_ref!r})",
                )
            if hop_ref.lower() in all_chain_ids_lower:
                raise GatewayConfigError(
                    "gateway_chain_cycle",
                    f"network.chains.{chain.id}: hop {hop_ref!r} references another chain (nested/cyclic chains are forbidden)",
                )

        if require_hop_targets:
            resolved_hops: list[GatewayProfile] = []
            seen_canonical_ids: set[str] = set()
            connect_relay_count = 0
            for hop_ref in chain.hops:
                hop_profile = resolve_gateway_reference(hop_ref, profiles, aliases)
                canon_lower = hop_profile.id.lower()
                if canon_lower in seen_canonical_ids:
                    raise GatewayConfigError(
                        "gateway_chain_cycle",
                        f"network.chains.{chain.id}: hop {hop_ref!r} aliases duplicate canonical gateway {hop_profile.id!r}",
                    )
                seen_canonical_ids.add(canon_lower)
                if hop_profile.connect_relay is not None:
                    connect_relay_count += 1
                resolved_hops.append(hop_profile)
            if connect_relay_count > 1:
                raise GatewayConfigError(
                    "gateway_chain_invalid",
                    f"network.chains.{chain.id}: at most one hop may configure connect_relay",
                )
            egress_hop = resolved_hops[-1]
            if egress_hop.driver == "policy-proxy" or egress_hop.url is None:
                raise GatewayConfigError(
                    "gateway_chain_invalid",
                    f"network.chains.{chain.id}: final egress hop {egress_hop.id!r} must not be a policy-proxy or lack an upstream URL",
                )
        chains[chain.id] = chain
    return chains


def load_gateway_chains_from_config(
    cfg: config.GlobalConfig,
    *,
    profiles: Mapping[str, GatewayProfile] | None = None,
    aliases: Mapping[str, str] | None = None,
    require_hop_targets: bool = True,
) -> dict[str, GatewayChainConfig]:
    """Validate and return ``chains_by_id`` from an effective ``GlobalConfig``."""
    if profiles is None or aliases is None:
        loaded_profiles, loaded_aliases = load_gateways_from_config(cfg)
        profiles = loaded_profiles if profiles is None else profiles
        aliases = loaded_aliases if aliases is None else aliases
    return validate_gateway_chains(
        cfg.network.chains,
        profiles,
        aliases,
        require_hop_targets=require_hop_targets,
    )


def load_gateways_from_config(
    cfg: config.GlobalConfig,
) -> tuple[dict[str, GatewayProfile], dict[str, str]]:
    """Validate and return ``(profiles_by_id, alias_to_id)`` from an effective ``GlobalConfig``."""
    sys_gws = _read_system_policy_gateways() if cfg.security_posture == "hardened" else None
    profiles, aliases = validate_gateway_layer(
        cfg.network.gateways,
        cfg.network.gateway_aliases,
        posture=cfg.security_posture,
        system_gateways=sys_gws,
    )
    if cfg.network.chains:
        validate_gateway_chains(
            cfg.network.chains,
            profiles,
            aliases,
            require_hop_targets=False,
        )
    return profiles, aliases


def resolve_gateway_reference(
    name_or_alias: str,
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str] | None = None,
) -> GatewayProfile:
    """Resolve a gateway ID or alias to its ``GatewayProfile`` or raise ``gateway_unknown``."""
    if name_or_alias in profiles:
        return profiles[name_or_alias]
    if aliases and name_or_alias in aliases:
        target = aliases[name_or_alias]
        if target in profiles:
            return profiles[target]
    for profile in profiles.values():
        if name_or_alias in profile.aliases:
            return profile
    raise GatewayConfigError("gateway_unknown", f"unknown gateway {name_or_alias!r}")


@dataclass(frozen=True)
class ResolvedNetworkRoute:
    """Result of monotonic network route and gateway precedence resolution."""

    route: RouteMode
    gateway_id: str | None
    gateway: GatewayProfile | None
    source: str
    locked: bool
    sensitive_egress: bool
    posture: str
    internal_no_proxy_suffixes: tuple[str, ...] = ()
    chain_id: str | None = None
    chain: GatewayChainConfig | None = None
    chain_gateways: tuple[GatewayProfile, ...] = ()


def _resolve_gateway_id_or_direct(
    selector: str | None,
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str],
    chains: Mapping[str, GatewayChainConfig] | None = None,
) -> tuple[str | None, GatewayProfile | None, GatewayChainConfig | None]:
    if selector is None or selector == "inherit":
        return None, None, None
    if selector == "direct":
        return "direct", None, None
    if chains and selector in chains:
        return chains[selector].id, None, chains[selector]
    profile = resolve_gateway_reference(selector, profiles, aliases)
    return profile.id, profile, None


def check_allowed_origins(
    profile: GatewayProfile,
    allowed_origins: Sequence[str] | None,
    *,
    context: str = "gateway",
) -> None:
    """Refuse a gateway whose origin or ``connect_relay.broker_url`` origin is outside
    ``network.allowed_gateway_origins``.

    ``None`` is unrestricted; an explicit empty allowlist admits nothing.
    """
    if allowed_origins is None:
        return
    normalized_allowed = {normalize_origin(o, field_name="network.allowed_gateway_origins") for o in allowed_origins}
    if profile.origin is not None and profile.origin not in normalized_allowed:
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"{context} {profile.id!r} origin {profile.origin!r} is not in network.allowed_gateway_origins",
        )
    broker_orig = profile.connect_broker_origin
    if broker_orig is not None and broker_orig not in normalized_allowed:
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"{context} {profile.id!r} connect_relay.broker_url origin {broker_orig!r} "
            "is not in network.allowed_gateway_origins",
        )



def resolve_network_route(
    cfg: config.GlobalConfig,
    *,
    system_locks: Collection[str] | None = None,
    system_network: Mapping[str, Any] | None = None,
    profile_gateway: str | None = None,
    project_id: str | None = None,
    cli_route: str | None = None,
    cli_gateway: str | None = None,
) -> ResolvedNetworkRoute:
    """Resolve effective ``network.route`` and ``network.gateway`` monotonically.

    Precedence:
      System lock (non-bypassable) -> System default -> Machine default ->
      Profile binding -> Project binding -> CLI override.

    Enforces:
    - Any lower layer contradicting a locked System Policy key raises
      ``policy_widening_forbidden``.
    - Any unlocked request for ``direct`` when ``sensitive_egress == True`` raises
      ``network_route_conflict``.
    - Selected gateway origin must satisfy ``network.allowed_gateway_origins`` unless it is null
      (an explicit empty allowlist admits no gateway).
    """
    locks = set(agent_config.system_locks() if system_locks is None else system_locks)
    profiles, aliases = load_gateways_from_config(cfg)
    chains = (
        validate_gateway_chains(cfg.network.chains, profiles, aliases, require_hop_targets=True)
        if cfg.network.chains
        else {}
    )
    posture = cfg.security_posture
    sensitive_egress = bool(cfg.network.sensitive_egress)

    if cli_route is not None and cli_route not in {"direct", "gateway", "proxy", "auto"}:
        raise GatewayConfigError("gateway_config_invalid", f"invalid CLI route {cli_route!r}")
    if cli_route == "direct" and cli_gateway is not None and cli_gateway not in {"direct", "inherit"}:
        raise GatewayConfigError(
            "network_route_conflict",
            "cannot combine --route direct with a named --gateway",
        )

    sys_route_locked = "network.route" in locks
    sys_gw_locked = "network.gateway" in locks
    sys_egress_locked = "network.sensitive_egress" in locks

    sys_route_floor: str | None = cfg.network.system_route_floor
    if sys_route_floor is None and system_network and isinstance(system_network.get("route"), str):
        sys_route_floor = system_network["route"]
    has_sys_route_floor = sys_route_floor in {"gateway", "proxy"}
    sys_sensitive_floor = bool(
        cfg.network.system_sensitive_egress_floor
        or (system_network and system_network.get("sensitive_egress") is True)
    )

    locked_route = cfg.network.route if sys_route_locked else None
    locked_gw_id: str | None = None
    locked_gw_profile: GatewayProfile | None = None
    locked_chain: GatewayChainConfig | None = None
    if sys_gw_locked and cfg.network.gateway is not None:
        if cfg.network.gateway.lower() in _RESERVED_GATEWAY_IDS:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"network.gateway={cfg.network.gateway!r} is a reserved name; set network.route instead",
            )
        locked_gw_id, locked_gw_profile, locked_chain = _resolve_gateway_id_or_direct(
            cfg.network.gateway, profiles, aliases, chains
        )

    # Check all lower-layer requests against System locks first (monotonic enforcement).
    proj_gw_raw: str | None = None
    if project_id and project_id in cfg.projects:
        proj_gw_raw = cfg.projects[project_id].gateway

    lower_layers: tuple[tuple[str, str | None, str | None], ...] = (
        ("profile", None, profile_gateway),
        ("project", None, proj_gw_raw),
        ("cli", cli_route, cli_gateway),
    )
    for layer_name, req_route, req_gw in lower_layers:
        if req_route is None and (req_gw is None or req_gw == "inherit"):
            continue
        req_direct = req_route == "direct" or req_gw == "direct"
        if has_sys_route_floor:
            if req_direct:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"{layer_name} requested direct route while system policy sets network.route={sys_route_floor!r}",
                )
            if req_route == "auto":
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"{layer_name} route 'auto' widens system policy network.route={sys_route_floor!r}",
                )
        if sys_route_locked:
            if locked_route in {"gateway", "proxy"} and req_direct:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"{layer_name} requested direct route while network.route is locked to {locked_route!r}",
                )
            if locked_route == "direct" and req_gw is not None and req_gw not in {"direct", "inherit"}:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"{layer_name} requested gateway {req_gw!r} while network.route is locked to 'direct'",
                )
            if req_route is not None and locked_route is not None and req_route != locked_route:
                if not ({req_route, locked_route} <= {"gateway", "proxy"}):
                    raise GatewayConfigError(
                        "policy_widening_forbidden",
                        f"{layer_name} route {req_route!r} violates locked network.route={locked_route!r}",
                    )
        if (sys_egress_locked or sys_sensitive_floor) and sensitive_egress and req_direct:
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"{layer_name} requested direct route while system policy sets network.sensitive_egress=true",
            )
        if sys_gw_locked and locked_gw_id is not None:
            if req_direct:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"{layer_name} requested direct route while network.gateway is locked to {locked_gw_id!r}",
                )
            if req_gw is not None and req_gw != "inherit":
                cand_id, _, _ = _resolve_gateway_id_or_direct(req_gw, profiles, aliases, chains)
                if cand_id != locked_gw_id:
                    raise GatewayConfigError(
                        "policy_widening_forbidden",
                        f"{layer_name} gateway {req_gw!r} violates locked network.gateway={locked_gw_id!r}",
                    )

    if cfg.network.internal_no_proxy_suffixes:
        top_no_proxy = _validate_host_rule_list(
            list(cfg.network.internal_no_proxy_suffixes),
            context="network.internal_no_proxy_suffixes",
            allow_wildcard_star=False,
        )
    else:
        top_no_proxy = ()

    def _merge_and_check_no_proxy(gw_prof: GatewayProfile) -> tuple[str, ...]:
        relay = gw_prof.connect_relay
        if top_no_proxy and relay is not None:
            _assert_disjoint_host_lists(
                top_no_proxy, "network.internal_no_proxy_suffixes", relay.blocked_hosts, "blocked_hosts"
            )
            _assert_disjoint_host_lists(
                top_no_proxy, "network.internal_no_proxy_suffixes", relay.run_allowed_hosts, "run_allowed_hosts"
            )
            _assert_disjoint_host_lists(
                top_no_proxy, "network.internal_no_proxy_suffixes", relay.login_allowed_hosts, "login_allowed_hosts"
            )
            _assert_disjoint_host_lists(
                top_no_proxy,
                "network.internal_no_proxy_suffixes",
                relay.gui_connect_allowed_hosts,
                "gui_connect_allowed_hosts",
            )
        relay_suffixes = relay.internal_no_proxy_suffixes if relay is not None else ()
        return tuple(dict.fromkeys((*top_no_proxy, *relay_suffixes)))

    def _finalize_gateway_or_chain(
        gw_prof: GatewayProfile | None,
        chain_cfg: GatewayChainConfig | None,
        *,
        resolved_source: str,
        resolved_locked: bool,
    ) -> ResolvedNetworkRoute:
        if chain_cfg is not None:
            hop_profiles = tuple(resolve_gateway_reference(h, profiles, aliases) for h in chain_cfg.hops)
            no_proxy_entries: list[str] = list(top_no_proxy)
            for hop in hop_profiles:
                check_allowed_origins(
                    hop,
                    cfg.network.allowed_gateway_origins,
                    context=f"chain.{chain_cfg.id}.hop.{hop.id}",
                )
                for entry in _merge_and_check_no_proxy(hop):
                    if entry not in no_proxy_entries:
                        no_proxy_entries.append(entry)
            egress = hop_profiles[-1]
            return ResolvedNetworkRoute(
                route="gateway",
                gateway_id=chain_cfg.id,
                gateway=egress,
                source=resolved_source,
                locked=resolved_locked,
                sensitive_egress=sensitive_egress,
                posture=posture,
                internal_no_proxy_suffixes=tuple(no_proxy_entries),
                chain_id=chain_cfg.id,
                chain=chain_cfg,
                chain_gateways=hop_profiles,
            )
        assert gw_prof is not None
        if gw_prof.driver == "policy-proxy" or gw_prof.url is None:
            raise GatewayConfigError(
                "gateway_chain_invalid",
                f"standalone policy-proxy {gw_prof.id!r} requires a downstream egress hop in a gateway chain",
            )
        merged_no_proxy = _merge_and_check_no_proxy(gw_prof)
        check_allowed_origins(gw_prof, cfg.network.allowed_gateway_origins)
        return ResolvedNetworkRoute(
            route="gateway",
            gateway_id=gw_prof.id,
            gateway=gw_prof,
            source=resolved_source,
            locked=resolved_locked,
            sensitive_egress=sensitive_egress,
            posture=posture,
            internal_no_proxy_suffixes=merged_no_proxy,
        )

    # If System Policy locks both or locks gateway/route to gateway, determine effective state.
    if sys_gw_locked and (locked_gw_profile is not None or locked_chain is not None):
        if locked_route == "direct":
            raise GatewayConfigError(
                "network_route_conflict",
                "locked network.route='direct' conflicts with locked network.gateway",
            )
        return _finalize_gateway_or_chain(
            locked_gw_profile,
            locked_chain,
            resolved_source="system_lock",
            resolved_locked=True,
        )

    # Walk unlocked precedence layers from lowest to highest.
    eff_route: str | None = None
    eff_gw_selector: str | None = None
    source = "default"

    if system_network:
        if system_network.get("route") is not None:
            eff_route = str(system_network["route"])
            source = "system_default"
        if system_network.get("gateway") is not None:
            sys_gw_sel = str(system_network["gateway"])
            if sys_gw_sel.lower() in _RESERVED_GATEWAY_IDS:
                raise GatewayConfigError(
                    "gateway_config_invalid",
                    f"network.gateway={sys_gw_sel!r} is a reserved name; set network.route instead",
                )
            eff_gw_selector = sys_gw_sel
            source = "system_default"

    if cfg.network.route is not None:
        eff_route = cfg.network.route
        source = "system_lock" if sys_route_locked else "machine"
    if cfg.network.gateway is not None:
        if cfg.network.gateway.lower() in _RESERVED_GATEWAY_IDS:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"network.gateway={cfg.network.gateway!r} is a reserved name; set network.route instead",
            )
        eff_gw_selector = cfg.network.gateway
        source = "system_lock" if sys_gw_locked else "machine"

    if profile_gateway is not None and profile_gateway != "inherit":
        if profile_gateway == "direct":
            eff_route = "direct"
            eff_gw_selector = None
        else:
            eff_gw_selector = profile_gateway
            if eff_route in {None, "direct", "auto"}:
                eff_route = "gateway"
        source = "profile"

    if proj_gw_raw is not None and proj_gw_raw != "inherit":
        if proj_gw_raw == "direct":
            eff_route = "direct"
            eff_gw_selector = None
        else:
            eff_gw_selector = proj_gw_raw
            if eff_route in {None, "direct", "auto"}:
                eff_route = "gateway"
        source = "project"

    if cli_route is not None:
        eff_route = cli_route
        if cli_route == "direct":
            eff_gw_selector = None
        source = "cli"
    if cli_gateway is not None and cli_gateway != "inherit":
        if cli_gateway == "direct":
            eff_route = "direct"
            eff_gw_selector = None
        else:
            eff_gw_selector = cli_gateway
            if eff_route in {None, "direct", "auto"}:
                eff_route = "gateway"
        source = "cli"

    # Re-apply system route lock floor if route is locked while gateway wasn't.
    if sys_route_locked and locked_route is not None:
        eff_route = locked_route
        if source == "default":
            source = "system_lock"

    # Determine final route mode.
    final_route: RouteMode
    if eff_route == "direct":
        final_route = "direct"
    elif eff_route in {"gateway", "proxy"}:
        final_route = "gateway"
    else:
        # None or "auto"
        final_route = "gateway" if eff_gw_selector is not None else "direct"

    if has_sys_route_floor and final_route == "direct":
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"direct egress is forbidden while system policy sets network.route={sys_route_floor!r}",
        )

    if sensitive_egress and final_route == "direct":
        if sys_egress_locked or sys_sensitive_floor:
            raise GatewayConfigError(
                "policy_widening_forbidden",
                "direct egress is forbidden while system policy sets network.sensitive_egress=true",
            )
        raise GatewayConfigError(
            "network_route_conflict",
            "direct egress is forbidden while network.sensitive_egress=true",
        )

    if final_route == "direct":
        return ResolvedNetworkRoute(
            route="direct",
            gateway_id=None,
            gateway=None,
            source=source,
            locked=sys_route_locked,
            sensitive_egress=sensitive_egress,
            posture=posture,
            internal_no_proxy_suffixes=top_no_proxy,
        )

    if eff_gw_selector is None:
        raise GatewayConfigError(
            "network_route_conflict",
            f"network.route={eff_route!r} requires a configured gateway selection",
        )
    gw_id, gw_profile, gw_chain = _resolve_gateway_id_or_direct(eff_gw_selector, profiles, aliases, chains)
    if (gw_profile is None and gw_chain is None) or gw_id is None:
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"network.gateway={eff_gw_selector!r} does not resolve to a configured gateway",
        )
    return _finalize_gateway_or_chain(
        gw_profile,
        gw_chain,
        resolved_source=source,
        resolved_locked=sys_route_locked or sys_gw_locked,
    )


def map_profile_providers(
    gateway: GatewayProfile,
    providers: Mapping[str, Mapping[str, Mapping[str, Any]]],
    *,
    local_proxy_base_url: str | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Map ``profile.providers`` endpoints through ``gateway.provider_prefixes``.

    Every declared provider endpoint MUST map to an allowlisted full-segment prefix on
    ``gateway`` (via ``provider_upstream_map``, already-rewritten ``gateway.url + prefix``,
    or canonical origin matching a declared ``provider_prefixes`` key). Any unmapped
    external URL fails closed with ``network_route_conflict``.
    """
    raw_base = local_proxy_base_url if local_proxy_base_url is not None else gateway.url
    if raw_base is None:
        raise GatewayConfigError(
            "gateway_chain_invalid",
            f"gateway {gateway.id!r} has no upstream URL and requires a local proxy base URL",
        )
    target_base = raw_base.rstrip("/")
    gw_origin = gateway.origin
    gw_base_path = gateway.base_path
    mapped: dict[str, dict[str, dict[str, Any]]] = {}

    for env_id, group in providers.items():
        env_mapped: dict[str, dict[str, Any]] = {}
        for provider_id, entry in group.items():
            raw_endpoint = entry.get("endpoint")
            if not isinstance(raw_endpoint, str) or not raw_endpoint:
                raise GatewayConfigError(
                    "network_route_conflict",
                    f"profile provider {env_id}.{provider_id} is missing an endpoint",
                )
            norm_endpoint = normalize_gateway_url(
                raw_endpoint.rstrip("/"),
                field_name=f"providers.{env_id}.{provider_id}.endpoint",
            )
            rewritten = _rewrite_provider_endpoint(
                gateway,
                provider_id,
                norm_endpoint,
                gw_origin=gw_origin,
                gw_base_path=gw_base_path,
                target_base=target_base,
            )
            if rewritten is None:
                raise GatewayConfigError(
                    "network_route_conflict",
                    f"profile provider {env_id}.{provider_id} endpoint {norm_endpoint!r} "
                    f"is not mapped by gateway {gateway.id!r} provider_prefixes",
                )
            updated = dict(entry)
            updated["endpoint"] = rewritten
            env_mapped[provider_id] = updated
        mapped[env_id] = env_mapped
    return mapped


def _rewrite_provider_endpoint(
    gateway: GatewayProfile,
    provider_id: str,
    norm_endpoint: str,
    *,
    gw_origin: str | None,
    gw_base_path: str,
    target_base: str,
) -> str | None:
    parsed = urllib.parse.urlsplit(norm_endpoint)
    ep_origin = url_origin(norm_endpoint)
    ep_path = parsed.path

    # 1. Explicit provider_upstream_map (longest full-segment URL match).
    best_upstream: tuple[int, str, str] | None = None
    for upstream_url, prefix in gateway.provider_upstream_map.items():
        u_origin = url_origin(upstream_url)
        u_path = urllib.parse.urlsplit(upstream_url).path
        if ep_origin != u_origin:
            continue
        if not u_path:
            rest = ep_path
        elif ep_path == u_path:
            rest = ""
        elif ep_path.startswith(u_path + "/"):
            rest = ep_path[len(u_path):]
        else:
            continue
        score = len(upstream_url)
        if best_upstream is None or score > best_upstream[0]:
            best_upstream = (score, prefix, rest)
    if best_upstream is not None:
        _, prefix, rest = best_upstream
        if gateway.is_blocked_agent_path(prefix + rest):
            return None
        return f"{target_base}{prefix}{rest}"

    # 2. Already targeting this gateway's origin + base_path + declared provider prefix.
    if gw_origin is not None and ep_origin == gw_origin:
        if not gw_base_path:
            rel_path = ep_path
        elif ep_path == gw_base_path:
            rel_path = ""
        elif ep_path.startswith(gw_base_path + "/"):
            rel_path = ep_path[len(gw_base_path):]
        else:
            rel_path = ""
        if rel_path and gateway.match_provider_prefix(rel_path) is not None:
            if gateway.is_blocked_agent_path(rel_path):
                return None
            return f"{target_base}{rel_path}"

    # 3. Canonical provider origin matching a declared provider_prefixes key.
    for key, prefix in gateway.provider_prefixes.items():
        canonical_origins = CANONICAL_PROVIDER_ORIGINS.get(key.lower(), ())
        if ep_origin in canonical_origins:
            candidate_path = prefix + ep_path
            if gateway.is_blocked_agent_path(candidate_path):
                return None
            return f"{target_base}{candidate_path}"

    del provider_id
    return None


@dataclass(frozen=True)
class ResolvedHarnessSelection:
    """Result of the 4-step interactive-TTY harness cascade."""

    harness_id: str
    source: Literal["cli", "project", "defaults", "single_harness"]


def resolve_harness_selector(
    cli_harness: str | None = None,
    *,
    cfg: config.GlobalConfig | None = None,
    project_id: str | None = None,
    installed_harnesses: Sequence[str] | None = None,
    owner: str = "operator",
    launch_class: str = "interactive",
    non_interactive: bool = False,
    use_defaults: bool = True,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    system_locks: Collection[str] | None = None,
) -> ResolvedHarnessSelection:
    """Resolve target harness with strict interactive-operator-TTY gating on Steps 2-4.

    Step 1: Explicit ``cli_harness`` (always honored).
    Steps 2-4 (ONLY when ``owner == "operator"``, ``launch_class == "interactive"``,
    all 3 stdio streams are TTYs, no CI/headless env, no ``--non-interactive``, and
    ``use_defaults=True``):
      Step 2: ``projects.<id>.default_harness``
      Step 3: ``defaults.harness``
      Step 4: Single installed harness (standard/permissive posture only; never hardened)
    Otherwise raises ``missing_required_selector``.
    """
    if cli_harness is not None:
        return ResolvedHarnessSelection(
            harness_id=resolve_harness_id(cli_harness),
            source="cli",
        )

    interactive = launch_defaults.is_interactive_operator_launch(
        owner=owner,
        launch_class=launch_class,
        non_interactive=non_interactive,
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    )
    if not interactive or not use_defaults:
        raise GatewayConfigError(
            "missing_required_selector",
            "explicit --harness is required outside interactive operator TTY launches",
        )

    locks = set(agent_config.system_locks() if system_locks is None else system_locks)
    default_harness_locked = "defaults.harness" in locks and cfg is not None
    locked_default_harness: str | None = (
        resolve_harness_id(cfg.defaults.harness)
        if (default_harness_locked and cfg is not None and cfg.defaults.harness is not None)
        else None
    )

    # Step 2: Project default_harness (must not contradict system-locked defaults.harness)
    if cfg is not None and project_id and project_id in cfg.projects:
        proj_harness = cfg.projects[project_id].default_harness
        if proj_harness is not None:
            resolved_proj = resolve_harness_id(proj_harness)
            if default_harness_locked and resolved_proj != locked_default_harness:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"projects.{project_id}.default_harness={resolved_proj!r} violates locked "
                    f"defaults.harness={locked_default_harness!r}",
                )
            return ResolvedHarnessSelection(
                harness_id=resolved_proj,
                source="project",
            )

    # Step 3: Machine/system defaults.harness
    if cfg is not None and cfg.defaults.harness is not None:
        return ResolvedHarnessSelection(
            harness_id=resolve_harness_id(cfg.defaults.harness),
            source="defaults",
        )

    # Step 4: Single installed harness (standard/permissive posture only; never overrides locked null default)
    posture = cfg.security_posture if cfg is not None else "permissive"
    if posture != "hardened" and not default_harness_locked and installed_harnesses is not None:
        canonical_installed = sorted(
            {
                resolve_harness_id(h)
                for h in installed_harnesses
                if h in ADAPTERS or h in {"claude", "codex", "agy", "claude-code", "codex-cli"}
            }
        )
        if len(canonical_installed) == 1:
            return ResolvedHarnessSelection(
                harness_id=canonical_installed[0],
                source="single_harness",
            )

    raise GatewayConfigError(
        "missing_required_selector",
        "no harness selected; pass --harness <claude|codex|opencode|pi|muse|agy>",
    )


def validate_ca_bundle_path(ca_bundle_path: str | Path) -> tuple[Path, bytes]:
    """Validate a corporate PEM CA bundle path and return ``(resolved_path, pem_bytes)``."""
    raw = str(ca_bundle_path)
    if not raw or _has_control_or_newline(raw):
        raise GatewayConfigError("gateway_ca_bundle_invalid", "CA bundle path is invalid")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise GatewayConfigError(
            "gateway_ca_bundle_invalid",
            f"CA bundle path must be absolute: {raw!r}",
        )
    try:
        pem_bytes = git_trust._check_bundle(path)
    except git_trust.GitTrustError as exc:
        raise GatewayConfigError("gateway_ca_bundle_invalid", str(exc)) from exc
    return path, pem_bytes


_SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"


def _collect_os_root_pem_bytes() -> bytes:
    """Collect trusted OS root CA certificates as PEM bytes across Linux, macOS, and Windows.

    Intentionally ignores ambient ``SSL_CERT_FILE`` (never reading ``verify_paths.cafile``
    or ``ssl.create_default_context()``) so an untrusted process environment variable
    cannot poison the synthesized combined CA bundle.
    """
    import certifi
    if sys.platform == "win32":
        enum_certs = getattr(ssl, "enum_certificates", None)
        if callable(enum_certs):
            try:
                pem_blocks: list[bytes] = []
                for der, encoding, trust in enum_certs("ROOT"):
                    if encoding != "x509_asn":
                        continue
                    if trust is not True and (
                        not isinstance(trust, (set, frozenset, tuple, list))
                        or _SERVER_AUTH_OID not in trust
                    ):
                        continue
                    if hashlib.sha256(der).hexdigest() in git_trust.DISTRUSTED_CERTIFICATES:
                        continue
                    pem_blocks.append(ssl.DER_cert_to_PEM_cert(der).encode("ascii"))
                if pem_blocks:
                    return b"".join(pem_blocks)
            except (ssl.SSLError, OSError, ValueError):
                pass

    candidates: list[Path] = []
    if sys.platform == "darwin":
        candidates.extend(Path(p) for p in git_trust.MACOS_BUNDLES)
    elif sys.platform.startswith("linux"):
        candidates.extend(Path(p) for p in git_trust.LINUX_BUNDLES)

    verify_paths = ssl.get_default_verify_paths()
    openssl_cafile = verify_paths.openssl_cafile
    if openssl_cafile:
        openssl_path = Path(openssl_cafile)
        if openssl_path not in candidates:
            candidates.append(openssl_path)

    for candidate in candidates:
        if candidate.is_file():
            try:
                pem = git_trust._check_bundle(candidate)
                if pem:
                    return pem
            except git_trust.GitTrustError:
                continue

    certifi_path = Path(certifi.where())
    try:
        return git_trust._check_bundle(certifi_path)
    except git_trust.GitTrustError as exc:
        raise GatewayConfigError("gateway_ca_bundle_invalid", f"no usable OS root CA bundle found: {exc}") from exc


def build_gateway_ssl_context(
    ca_bundle_path: str | Path | None = None,
    *,
    use_truststore: bool = True,
    include_os_roots: bool = True,
) -> ssl.SSLContext:
    """Build a TLS 1.2+ ``SSLContext`` using ``truststore`` and optional corporate ``ca_bundle_path``.

    Suitable for both ``httpx.AsyncClient(verify=ctx)`` and ``asyncio.open_connection(ssl=ctx)``.
    """
    import truststore
    corp_pem: bytes | None = None
    if ca_bundle_path is not None:
        _, corp_pem = validate_ca_bundle_path(ca_bundle_path)

    if corp_pem is None and include_os_roots and use_truststore and sys.platform in {"darwin", "win32"}:
        ctx: ssl.SSLContext = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        return ctx

    # On Linux and other non-darwin/win32 platforms, OpenSSL's load_default_certs()
    # (used by truststore) honors ambient SSL_CERT_FILE/SSL_CERT_DIR. Build a clean
    # OpenSSL context explicitly populated from trusted platform root bundles
    # (+ optional corporate CA bundle), as well as on macOS/Windows custom-CA or
    # pinned-CA modes.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    pem_parts: list[bytes] = []
    if include_os_roots:
        pem_parts.append(_collect_os_root_pem_bytes())
    if corp_pem is not None:
        pem_parts.append(corp_pem)
    combined = b"\n".join(part.strip() for part in pem_parts if part.strip()) + b"\n"
    ctx.load_verify_locations(cadata=combined.decode("ascii"))
    return ctx


def synthesize_combined_ca_bundle(
    session_dir: Path,
    ca_bundle_path: str | Path | None = None,
    *,
    filename: str = "ca-bundle.pem",
) -> Path:
    """Synthesize a per-session ``0600`` combined CA bundle (OS roots + corporate CA bundle)."""
    if not filename or "/" in filename or "\\" in filename or filename in {".", ".."}:
        raise GatewayConfigError("gateway_ca_bundle_invalid", "invalid combined CA bundle filename")
    if session_dir.is_symlink():
        raise GatewayConfigError("gateway_ca_bundle_invalid", "session directory must not be a symlink")
    session_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        dir_info = session_dir.lstat()
        if not stat.S_ISDIR(dir_info.st_mode) or stat.S_ISLNK(dir_info.st_mode):
            raise GatewayConfigError("gateway_ca_bundle_invalid", "session directory is not a real directory")

    parts = [_collect_os_root_pem_bytes().strip()]
    if ca_bundle_path is not None:
        _, corp_pem = validate_ca_bundle_path(ca_bundle_path)
        parts.append(corp_pem.strip())
    payload = b"\n".join(part for part in parts if part) + b"\n"

    dest = session_dir / filename
    if os.path.lexists(dest) and dest.is_symlink():
        raise GatewayConfigError("gateway_ca_bundle_invalid", "combined CA bundle target must not be a symlink")
    fd, tmp_name = tempfile.mkstemp(prefix=".ca-", suffix=".tmp", dir=session_dir)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
    try:
        transactions._sync_directory(session_dir)
    except OSError:
        pass
    return dest


def capture_host_proxy_url(env: Mapping[str, str] | None = None) -> str | None:
    """Capture the ambient host HTTPS/ALL proxy URL BEFORE child env scrubbing."""
    source = os.environ if env is None else env
    for key in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        val = source.get(key, "").strip()
        if val:
            return val
    return None


def build_no_proxy_value(internal_no_proxy_suffixes: Sequence[str] = ()) -> str:
    """Build deterministic ``NO_PROXY`` value: loopback entries + validated internal suffixes."""
    entries: list[str] = list(_LOOPBACK_NO_PROXY_ENTRIES)
    for idx, suffix in enumerate(internal_no_proxy_suffixes):
        validated = validate_psl_host_rule(
            suffix,
            context=f"internal_no_proxy_suffixes[{idx}]",
            allow_wildcard_star=False,
        )
        if validated not in entries:
            entries.append(validated)
    return ",".join(entries)
