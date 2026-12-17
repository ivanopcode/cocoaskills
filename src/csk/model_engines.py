"""Closed inference engine command compiler, UDS custody, and hardened binary closures.

Security invariants:
- Closed typed ``LaunchPresetParams`` strictly rejects any ``executable``,
  ``extra_args``, ``argv``, ``env``, or unknown field from catalog presets.
- Zero ``shell=True`` anywhere; every inference engine command is compiled
  deterministically as a closed ``argv`` tuple for ``llama.cpp``, ``strata``,
  ``mlx-lm``, ``vllm``, and ``ollama``.
- ``llama.cpp`` (``llama-server``) hardening:
  - POSIX short-path ``0700`` UDS (``len(utf8(path)) <= 96`` guaranteed,
    falling back to ``/tmp/csk-r-<uid>/<12hex>.sock`` in an owner-verified
    ``0700`` directory inside root-owned sticky ``/tmp`` when ``csk_home`` is
    too long); Windows uses ``127.0.0.1:<ephemeral_port>`` + ``--api-key-file``.
  - Core flags ALWAYS appended LAST so they can never be overridden:
    ``--model``, ``--host``, ``--api-key-file``, ``--offline``,
    ``--no-webui``, ``--no-slots``, ``--alias``.
  - Child environment strictly scrubs ALL ``LLAMA_ARG_*``, ``LLAMA_API_KEY``,
    ``DYLD_*``, ``LD_*``, proxy variables, and cloud/provider API variables.
  - ``operator_extra_args[]`` is FORBIDDEN under ``sensitive_egress=True`` or
    ``posture="hardened"`` (``local_model_arg_forbidden``); in
    ``standard``/``permissive`` without ``sensitive_egress``, ONLY a closed
    benign allowlist is permitted, deterministically blocking downloader,
    agent/tool, MCP-proxy, preset, host/port, RPC, LoRA, log, and auth flags.
- Symlink-and-target custody verification inspects every ancestor directory,
  every symlink hop, and final executable target; in ``hardened`` posture,
  script engines are refused, all transitive non-system shared-library
  dependencies are discovered and custody-verified, and the binary
  (``closures/<sha256>/bin/<name>``) plus discovered libraries
  (``closures/<sha256>/lib/*``) and declared closure files are copied into a
  manager-owned content-addressed closure directory and post-verified on both
  creation and reuse against ``executable_closure_sha256`` before launch.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import errno
import hashlib
import hmac
import math
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any, Literal
import unicodedata

from . import identifiers, transactions
from .model_fetchers import (
    ModelFetcherError,
    normalize_sha256,
    validate_rel_posix_path,
)

EngineName = Literal["llama.cpp", "strata", "mlx-lm", "vllm", "ollama"]
FlashAttnMode = Literal["on", "off", "auto"]
EndpointKind = Literal["uds", "tcp"]

SUPPORTED_ENGINES: tuple[EngineName, ...] = (
    "llama.cpp",
    "strata",
    "mlx-lm",
    "vllm",
    "ollama",
)

ENGINE_DEFAULT_BINARIES: dict[str, str] = {
    "llama.cpp": "llama-server",
    "strata": "strata-server",
    "mlx-lm": "mlx_lm.server",
    "vllm": "vllm",
    "ollama": "ollama",
}

ENGINE_DEFAULT_DIALECTS: dict[str, tuple[str, ...]] = {
    "llama.cpp": ("openai_responses", "openai_chat", "anthropic"),
    "strata": ("openai_responses", "openai_chat", "anthropic"),
    "mlx-lm": ("openai_chat",),
    "vllm": ("openai_responses", "openai_chat"),
    "ollama": ("openai_chat", "anthropic"),
}

MAX_UDS_PATH_BYTES = 96
CLOSURE_MANIFEST_SCHEME = "csk-engine-closure-sha256/1"
_MAX_SYMLINK_HOPS = 40
_CHUNK_BYTES = 256 * 1024

_TRUSTED_ADMIN_GIDS: frozenset[int] = frozenset({0, 80} if sys.platform == "darwin" else {0})

_VALID_CACHE_TYPES: frozenset[str] = frozenset(
    {"f32", "f16", "bf16", "q8_0", "q4_0", "q4_1", "iq4_nl", "q5_0", "q5_1"}
)
_VALID_FLASH_ATTN: frozenset[str] = frozenset({"on", "off", "auto"})
_VALID_REASONING_FORMATS: frozenset[str] = frozenset({"none", "deepseek", "deepseek-legacy", "auto"})

ALLOWED_PRESET_KEYS: frozenset[str] = frozenset(
    {
        "ctx_size",
        "gpu_layers",
        "threads",
        "threads_batch",
        "batch_size",
        "ubatch_size",
        "parallel",
        "temperature_milli",
        "top_p_milli",
        "top_k",
        "min_p_milli",
        "repeat_penalty_milli",
        "flash_attn",
        "cache_type_k",
        "cache_type_v",
        "jinja",
        "seed",
        "mlock",
        "no_mmap",
        "max_tokens",
        "reasoning_budget",
        "reasoning_format",
        "min_memory_gb",
    }
)

FORBIDDEN_PRESET_KEYS: frozenset[str] = frozenset(
    {
        "executable",
        "binary",
        "command",
        "argv",
        "args",
        "extra_args",
        "operator_extra_args",
        "shell",
        "env",
        "host",
        "port",
        "model",
        "model_path",
        "weights",
        "weights_path",
        "api_key",
        "api_key_file",
        "path",
        "rpc",
        "lora",
        "log_file",
        "models_preset",
        "ui_config_file",
    }
)

# Explicit high-risk llama-server flags denied unconditionally (defense-in-depth
# alongside the closed benign allowlist).
FORBIDDEN_LLAMA_FLAGS: frozenset[str] = frozenset(
    {
        "-hf",
        "-hfr",
        "-hfd",
        "-hfrd",
        "-hff",
        "--hf-repo",
        "--hf-repo-draft",
        "--hf-repo-v",
        "--hf-file",
        "--hf-token",
        "-dr",
        "--docker-repo",
        "-mu",
        "--model-url",
        "-mmu",
        "--mmproj-url",
        "--mmproj",
        "-m",
        "--model",
        "--model-draft",
        "--offline",
        "--online",
        "-ag",
        "--agent",
        "--tools",
        "--tools-runtime",
        "--allow-unauthenticated-tools",
        "--ui-mcp-proxy",
        "--ui-config-file",
        "--webui",
        "--no-webui",
        "--webui-config",
        "--webui-config-file",
        "--webui-mcp-proxy",
        "--models-preset",
        "--models-dir",
        "--models-max",
        "--host",
        "--port",
        "--path",
        "--public-path",
        "--rpc",
        "--props",
        "--slot-save-path",
        "--slot-prompt-similarity",
        "--slots",
        "--no-slots",
        "--log-file",
        "--lora",
        "--lora-scaled",
        "--lora-init-without-apply",
        "--lora-base",
        "--control-vector",
        "--control-vector-scaled",
        "--api-key",
        "--api-key-file",
        "--ssl-key-file",
        "--ssl-cert-file",
        "--cors-origins",
        "--alias",
        "--metrics",
        "--chat-template-file",
        "--grammar-file",
        "--state",
        "--export-graph",
        "--dump-kv-cache",
    }
)

FORBIDDEN_LLAMA_FLAG_PREFIXES: tuple[str, ...] = (
    "--ui-mcp-proxy",
    "--webui-mcp-proxy",
    "--hf-",
    "--model-url",
    "--mmproj",
    "--docker-repo",
    "--tools",
    "--agent",
    "--models-",
    "--slot-save",
    "--api-key",
    "--ssl-",
    "--lora",
)

# Closed benign operator_extra_args allowlists per engine.
_LLAMA_BENIGN_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--mlock",
        "--no-mmap",
        "--no-kv-offload",
        "--cont-batching",
        "--no-cont-batching",
        "--no-warmup",
    }
)

# (flag -> (kind, min_val, max_val))
_LLAMA_BENIGN_VALUE_FLAGS: dict[str, tuple[Literal["int", "float"], float, float]] = {
    "--threads-batch": ("int", 1, 1024),
    "--seed": ("int", -1, 2_147_483_647),
    "--repeat-penalty": ("float", 0.5, 3.0),
    "--repeat-last-n": ("int", -1, 65536),
    "--min-p": ("float", 0.0, 1.0),
    "--top-k": ("int", 0, 1000),
    "--top-p": ("float", 0.001, 1.0),
    "--temp": ("float", 0.0, 2.0),
    "--mirostat": ("int", 0, 2),
    "--mirostat-lr": ("float", 0.0001, 1.0),
    "--mirostat-ent": ("float", 0.0001, 20.0),
    "--defrag-thold": ("float", -1.0, 1.0),
    "--n-predict": ("int", -1, 1_048_576),
}

_OTHER_ENGINE_BENIGN_BOOL_FLAGS: dict[str, frozenset[str]] = {
    "strata": frozenset({"--mlock", "--no-mmap"}),
    "mlx-lm": frozenset(),
    "vllm": frozenset({"--enforce-eager"}),
    "ollama": frozenset(),
}

_OTHER_ENGINE_BENIGN_VALUE_FLAGS: dict[str, dict[str, tuple[Literal["int", "float"], float, float]]] = {
    "strata": {
        "--threads-batch": ("int", 1, 1024),
        "--seed": ("int", -1, 2_147_483_647),
        "--repeat-penalty": ("float", 0.5, 3.0),
        "--min-p": ("float", 0.0, 1.0),
    },
    "mlx-lm": {
        "--temp": ("float", 0.0, 2.0),
        "--top-p": ("float", 0.001, 1.0),
        "--max-tokens": ("int", 1, 1_048_576),
    },
    "vllm": {
        "--seed": ("int", 0, 2_147_483_647),
        "--max-num-batched-tokens": ("int", 128, 1_048_576),
    },
    "ollama": {},
}

# Environment scrubbing lists for child inference engine processes.
_SCRUB_ENV_PREFIXES: tuple[str, ...] = (
    "LLAMA_",
    "DYLD_",
    "LD_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_",
    "CLAUDE_",
    "CODEX_",
    "OPENCODE_",
    "PI_",
    "MUSE_",
    "AGY_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "HF_",
    "HUGGINGFACE_",
    "HUGGING_FACE_",
    "TRANSFORMERS_",
    "OPENROUTER_",
    "GITHUB_",
    "GH_",
    "GITLAB_",
    "CSK_",
    "OLLAMA_",
    "VLLM_",
    "MLX_",
    "STRATA_",
    "PYTHON",
    "NODE_",
    "SSL_",
    "TLS_",
    "OPENSSL_",
    "CURL_",
    "REQUESTS_",
    "BASH_FUNC_",
)

_SCRUB_ENV_EXACT_UPPER: frozenset[str] = frozenset(
    {
        "LLAMA_API_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "FTP_PROXY",
        "SOCKS_PROXY",
        "SOCKS5_PROXY",
        "NO_PROXY",
        "PROXY",
        "GLIBC_TUNABLES",
        "GCONV_PATH",
        "LOCPATH",
        "BASH_ENV",
        "ENV",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "NETRC",
        "DOCKER_HOST",
        "KUBECONFIG",
    }
)

_SAFE_ENGINE_AMBIENT_EXACT: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TERM",
        "TZ",
        "TMPDIR",
        "TMP",
        "TEMP",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "CUDA_VISIBLE_DEVICES",
        "HIP_VISIBLE_DEVICES",
        "ROCR_VISIBLE_DEVICES",
        "HSA_OVERRIDE_GFX_VERSION",
        "GGML_VK_VISIBLE_DEVICES",
        "METAL_DEVICE_WRAPPER_TYPE",
        "OMP_NUM_THREADS",
    }
)

_INT_LITERAL_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_LITERAL_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]+)?$")


class ModelEngineError(ValueError):
    """Typed refusal raised by inference engine preset validation, custody, or compilation."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _format_milli(milli: int) -> str:
    sign = "-" if milli < 0 else ""
    mag = abs(milli)
    return f"{sign}{mag // 1000}.{mag % 1000:03d}"


def normalize_engine_name(raw: Any) -> EngineName:
    """Validate and return a canonical supported inference engine name."""
    if not isinstance(raw, str) or raw.strip() not in SUPPORTED_ENGINES:
        raise ModelEngineError(
            "local_model_engine_unsupported",
            f"unsupported inference engine {raw!r}; expected one of {', '.join(SUPPORTED_ENGINES)}",
        )
    return raw.strip()  # type: ignore[return-value]


def supported_dialects_for_engine(engine: str) -> tuple[str, ...]:
    """Return the default API dialects supported by ``engine``."""
    canonical = normalize_engine_name(engine)
    return ENGINE_DEFAULT_DIALECTS[canonical]


def default_binary_for_engine(engine: str) -> str:
    """Return the default executable basename for ``engine``."""
    canonical = normalize_engine_name(engine)
    return ENGINE_DEFAULT_BINARIES[canonical]


def _pick_ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# ---------------------------------------------------------------------------
# Closed Typed LaunchPresetParams
# ---------------------------------------------------------------------------

def _check_int_range(
    raw: Any,
    *,
    field_name: str,
    low: int,
    high: int,
    context: str,
) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ModelEngineError(
            "local_model_preset_invalid",
            f"{context}.{field_name}: must be an integer",
        )
    if not (low <= raw <= high):
        raise ModelEngineError(
            "local_model_preset_invalid",
            f"{context}.{field_name}: value {raw} out of range [{low}, {high}]",
        )
    return raw


@dataclass(frozen=True)
class LaunchPresetParams:
    """Closed, strictly typed inference launch parameters (zero executable/extra_args)."""

    ctx_size: int | None = None
    gpu_layers: int | Literal["auto", "all"] | None = None
    threads: int | None = None
    threads_batch: int | None = None
    batch_size: int | None = None
    ubatch_size: int | None = None
    parallel: int | None = None
    temperature_milli: int | None = None
    top_p_milli: int | None = None
    top_k: int | None = None
    min_p_milli: int | None = None
    repeat_penalty_milli: int | None = None
    flash_attn: FlashAttnMode | None = None
    cache_type_k: str | None = None
    cache_type_v: str | None = None
    jinja: bool | None = None
    seed: int | None = None
    mlock: bool | None = None
    no_mmap: bool | None = None
    max_tokens: int | None = None
    reasoning_budget: int | None = None
    reasoning_format: str | None = None
    min_memory_gb: int | None = None

    def __post_init__(self) -> None:
        ctx = "launch_preset"
        _check_int_range(self.ctx_size, field_name="ctx_size", low=128, high=2_097_152, context=ctx)
        if self.gpu_layers is not None:
            if isinstance(self.gpu_layers, bool):
                raise ModelEngineError("local_model_preset_invalid", f"{ctx}.gpu_layers: invalid boolean")
            if isinstance(self.gpu_layers, str):
                if self.gpu_layers not in {"auto", "all"}:
                    raise ModelEngineError(
                        "local_model_preset_invalid",
                        f"{ctx}.gpu_layers: string must be 'auto' or 'all'",
                    )
            elif isinstance(self.gpu_layers, int):
                if not (-1 <= self.gpu_layers <= 4096):
                    raise ModelEngineError(
                        "local_model_preset_invalid",
                        f"{ctx}.gpu_layers: integer out of range [-1, 4096]",
                    )
            else:
                raise ModelEngineError("local_model_preset_invalid", f"{ctx}.gpu_layers: invalid type")

        _check_int_range(self.threads, field_name="threads", low=1, high=1024, context=ctx)
        _check_int_range(self.threads_batch, field_name="threads_batch", low=1, high=1024, context=ctx)
        _check_int_range(self.batch_size, field_name="batch_size", low=1, high=131_072, context=ctx)
        _check_int_range(self.ubatch_size, field_name="ubatch_size", low=1, high=131_072, context=ctx)
        _check_int_range(self.parallel, field_name="parallel", low=1, high=64, context=ctx)
        _check_int_range(self.temperature_milli, field_name="temperature_milli", low=0, high=2000, context=ctx)
        _check_int_range(self.top_p_milli, field_name="top_p_milli", low=1, high=1000, context=ctx)
        _check_int_range(self.top_k, field_name="top_k", low=0, high=1000, context=ctx)
        _check_int_range(self.min_p_milli, field_name="min_p_milli", low=0, high=1000, context=ctx)
        _check_int_range(
            self.repeat_penalty_milli, field_name="repeat_penalty_milli", low=500, high=3000, context=ctx
        )
        if self.flash_attn is not None:
            if not isinstance(self.flash_attn, str) or self.flash_attn not in _VALID_FLASH_ATTN:
                raise ModelEngineError(
                    "local_model_preset_invalid",
                    f"{ctx}.flash_attn: must be one of 'on', 'off', 'auto'",
                )
        for cname, cval in (("cache_type_k", self.cache_type_k), ("cache_type_v", self.cache_type_v)):
            if cval is not None:
                if not isinstance(cval, str) or cval not in _VALID_CACHE_TYPES:
                    raise ModelEngineError(
                        "local_model_preset_invalid",
                        f"{ctx}.{cname}: unsupported cache quantization {cval!r}",
                    )
        for bname, bval in (("jinja", self.jinja), ("mlock", self.mlock), ("no_mmap", self.no_mmap)):
            if bval is not None and not isinstance(bval, bool):
                raise ModelEngineError("local_model_preset_invalid", f"{ctx}.{bname}: must be a boolean")
        _check_int_range(self.seed, field_name="seed", low=-1, high=2_147_483_647, context=ctx)
        _check_int_range(self.max_tokens, field_name="max_tokens", low=1, high=2_097_152, context=ctx)
        _check_int_range(
            self.reasoning_budget, field_name="reasoning_budget", low=-1, high=1_048_576, context=ctx
        )
        if self.reasoning_format is not None:
            if not isinstance(self.reasoning_format, str) or self.reasoning_format not in _VALID_REASONING_FORMATS:
                raise ModelEngineError(
                    "local_model_preset_invalid",
                    f"{ctx}.reasoning_format: must be one of {sorted(_VALID_REASONING_FORMATS)!r}, "
                    f"got {self.reasoning_format!r}",
                )
        _check_int_range(self.min_memory_gb, field_name="min_memory_gb", low=1, high=4096, context=ctx)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key in sorted(ALLOWED_PRESET_KEYS):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        return out


DEFAULT_LAUNCH_PRESETS: dict[str, LaunchPresetParams] = {
    "low_mem": LaunchPresetParams(
        ctx_size=4096,
        gpu_layers="auto",
        batch_size=256,
        ubatch_size=128,
        parallel=1,
        flash_attn="auto",
        cache_type_k="q8_0",
        cache_type_v="q8_0",
    ),
    "medium_ctx": LaunchPresetParams(
        ctx_size=16384,
        gpu_layers="auto",
        batch_size=512,
        ubatch_size=256,
        parallel=1,
        flash_attn="auto",
    ),
    "max_context": LaunchPresetParams(
        ctx_size=32768,
        gpu_layers="auto",
        batch_size=512,
        ubatch_size=256,
        parallel=1,
        flash_attn="on",
    ),
}


def parse_launch_preset(
    raw: LaunchPresetParams | Mapping[str, Any] | str | None,
    *,
    context: str = "launch_preset",
) -> LaunchPresetParams:
    """Strictly validate a closed launch preset object (or named default preset)."""
    if raw is None:
        return LaunchPresetParams()
    if isinstance(raw, LaunchPresetParams):
        return raw
    if isinstance(raw, str):
        preset = DEFAULT_LAUNCH_PRESETS.get(raw)
        if preset is None:
            raise ModelEngineError(
                "local_model_preset_invalid",
                f"{context}: unknown built-in preset {raw!r}",
            )
        return preset
    if not isinstance(raw, Mapping):
        raise ModelEngineError("local_model_preset_invalid", f"{context}: must be an object")

    for key in sorted(raw.keys()):
        if not isinstance(key, str):
            raise ModelEngineError("local_model_preset_invalid", f"{context}: preset keys must be strings")
        low = key.lower()
        if low in FORBIDDEN_PRESET_KEYS:
            raise ModelEngineError(
                "local_model_preset_invalid",
                f"{context}: forbidden field {key!r} is never permitted in launch presets",
            )
        if key not in ALLOWED_PRESET_KEYS:
            raise ModelEngineError(
                "local_model_preset_invalid",
                f"{context}: unsupported launch preset field {key!r}",
            )

    return LaunchPresetParams(
        ctx_size=raw.get("ctx_size"),
        gpu_layers=raw.get("gpu_layers"),
        threads=raw.get("threads"),
        threads_batch=raw.get("threads_batch"),
        batch_size=raw.get("batch_size"),
        ubatch_size=raw.get("ubatch_size"),
        parallel=raw.get("parallel"),
        temperature_milli=raw.get("temperature_milli"),
        top_p_milli=raw.get("top_p_milli"),
        top_k=raw.get("top_k"),
        min_p_milli=raw.get("min_p_milli"),
        repeat_penalty_milli=raw.get("repeat_penalty_milli"),
        flash_attn=raw.get("flash_attn"),
        cache_type_k=raw.get("cache_type_k"),
        cache_type_v=raw.get("cache_type_v"),
        jinja=raw.get("jinja"),
        seed=raw.get("seed"),
        mlock=raw.get("mlock"),
        no_mmap=raw.get("no_mmap"),
        max_tokens=raw.get("max_tokens"),
        reasoning_budget=raw.get("reasoning_budget"),
        reasoning_format=raw.get("reasoning_format"),
        min_memory_gb=raw.get("min_memory_gb"),
    )


# ---------------------------------------------------------------------------
# POSIX Short-Path 0700 UDS Helper & Custody Verification
# ---------------------------------------------------------------------------

def _ensure_private_0700_dir(path: Path, *, create: bool) -> None:
    if not os.path.lexists(path):
        if not create:
            return
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path, 0o700)
    try:
        st = path.lstat()
    except OSError as exc:
        raise ModelEngineError("local_model_uds_unsafe", f"cannot inspect UDS directory {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0)) or not stat.S_ISDIR(st.st_mode):
        raise ModelEngineError("local_model_uds_unsafe", f"UDS directory must be a real non-symlink dir: {path}")
    if sys.platform != "win32" and os.name == "posix":
        if st.st_uid != os.geteuid():
            raise ModelEngineError("local_model_uds_unsafe", f"UDS directory owner mismatch: {path}")
        if st.st_mode & 0o077:
            raise ModelEngineError(
                "local_model_uds_unsafe",
                f"UDS directory must be 0700 (got {oct(stat.S_IMODE(st.st_mode))}): {path}",
            )


def _verify_posix_tmp_base(base_dir: Path, *, uid: int, is_default_tmp: bool) -> None:
    """Verify POSIX UDS fallback parent directory (root-owned sticky ``/tmp`` or private root)."""
    try:
        lst = base_dir.lstat()
    except OSError as exc:
        raise ModelEngineError(
            "local_model_uds_unsafe",
            f"cannot inspect UDS fallback root {base_dir}: {exc}",
        ) from exc

    if stat.S_ISLNK(lst.st_mode):
        # macOS /tmp is a root-owned symlink to /private/tmp; reject any non-root symlink.
        if os.name != "posix" or lst.st_uid != 0:
            raise ModelEngineError(
                "local_model_uds_unsafe",
                f"UDS fallback root symlink must be root-owned: {base_dir}",
            )
        try:
            st = base_dir.stat()
        except OSError as exc:
            raise ModelEngineError(
                "local_model_uds_unsafe",
                f"dangling UDS fallback root symlink {base_dir}: {exc}",
            ) from exc
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or not (st.st_mode & stat.S_ISVTX):
            raise ModelEngineError(
                "local_model_uds_unsafe",
                f"UDS fallback root symlink target must be a root-owned sticky directory: {base_dir}",
            )
        return

    if not stat.S_ISDIR(lst.st_mode):
        raise ModelEngineError(
            "local_model_uds_unsafe",
            f"UDS fallback root must be a real directory: {base_dir}",
        )
    if os.name == "posix":
        is_root_sticky = lst.st_uid == 0 and bool(lst.st_mode & stat.S_ISVTX)
        if is_default_tmp:
            if not is_root_sticky:
                raise ModelEngineError(
                    "local_model_uds_unsafe",
                    f"UDS fallback root {base_dir} must be root-owned with sticky bit",
                )
        else:
            is_private_owned = lst.st_uid == uid and (lst.st_mode & 0o077) == 0
            if not (is_root_sticky or is_private_owned):
                raise ModelEngineError(
                    "local_model_uds_unsafe",
                    f"UDS fallback root {base_dir} must be root-owned sticky or 0700 owned by current user",
                )


def short_uds_path(
    csk_home: Path,
    instance_id: str,
    *,
    create_dir: bool = True,
    fallback_root: Path | None = None,
) -> Path:
    """Compute a short POSIX UDS path strictly ``<= 96`` UTF-8 bytes in a ``0700`` dir.

    Prefers ``<csk_home>/r/<12hex>.sock``. If that path exceeds 96 UTF-8 bytes,
    falls back to per-UID ``/tmp/csk-r-<uid>/<12hex>.sock`` (``0700`` inside
    root-owned sticky ``/tmp`` on POSIX, or ``<tempdir>/csk-r/<12hex>.sock`` on
    Windows) so multi-user hosts cannot pre-create a shared parent directory.
    """
    if not isinstance(instance_id, str) or not instance_id or _has_control_chars(instance_id):
        raise ModelEngineError("local_model_config_invalid", "instance_id must be a clean non-empty string")

    short_hex = hashlib.sha256(instance_id.encode("utf-8")).hexdigest()[:12]
    sock_name = f"{short_hex}.sock"

    primary_dir = Path(csk_home) / "r"
    primary_sock = primary_dir / sock_name
    if len(str(primary_sock).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
        if create_dir:
            _ensure_private_0700_dir(primary_dir, create=True)
        return primary_sock

    if sys.platform != "win32" and os.name == "posix":
        uid = os.geteuid()
        if fallback_root is None:
            base_parent = Path("/tmp")
            if create_dir:
                _verify_posix_tmp_base(base_parent, uid=uid, is_default_tmp=True)
        else:
            base_parent = Path(fallback_root)
            if create_dir:
                _verify_posix_tmp_base(base_parent, uid=uid, is_default_tmp=False)
        uid_dir = base_parent / f"csk-r-{uid}"
    else:
        base_parent = Path(fallback_root) if fallback_root is not None else Path(tempfile.gettempdir())
        uid_dir = base_parent / "csk-r"

    fallback_sock = uid_dir / sock_name
    if len(str(fallback_sock).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise ModelEngineError(
            "local_model_uds_path_too_long",
            f"UDS path {fallback_sock} exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
        )
    if create_dir:
        _ensure_private_0700_dir(uid_dir, create=True)
    return fallback_sock


def verify_uds_socket_custody(uds_path: Path) -> None:
    """Verify an existing UDS path and its parent ``0700`` directory belong to current UID."""
    if len(str(uds_path).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise ModelEngineError(
            "local_model_uds_path_too_long",
            f"UDS path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes: {uds_path}",
        )
    _ensure_private_0700_dir(uds_path.parent, create=False)
    try:
        st = uds_path.lstat()
    except OSError as exc:
        raise ModelEngineError("local_model_uds_unsafe", f"cannot inspect UDS socket {uds_path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
        raise ModelEngineError("local_model_uds_unsafe", f"path is not a Unix domain socket: {uds_path}")
    if sys.platform != "win32" and os.name == "posix":
        if st.st_uid != os.geteuid():
            raise ModelEngineError("local_model_uds_unsafe", f"UDS socket owner mismatch: {uds_path}")
        if st.st_mode & 0o077:
            raise ModelEngineError(
                "local_model_uds_unsafe",
                f"UDS socket permissions too permissive ({oct(stat.S_IMODE(st.st_mode))}): {uds_path}",
            )


# ---------------------------------------------------------------------------
# Child Environment Scrubber & operator_extra_args Guard
# ---------------------------------------------------------------------------

def build_engine_env(
    base_env: Mapping[str, str] | None = None,
    *,
    engine: str = "llama.cpp",
    extra_controlled_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a strictly scrubbed child environment for an inference engine process.

    Scrubs ALL ``LLAMA_ARG_*``, ``LLAMA_API_KEY``, ``DYLD_*``, ``LD_*``,
    all proxy variables, and cloud/provider API variables, retaining only
    minimal OS/locale/temp/GPU-device variables plus explicit Core-controlled
    overrides.
    """
    normalize_engine_name(engine)
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        upper = key.upper()
        if upper in _SCRUB_ENV_EXACT_UPPER or upper.startswith(_SCRUB_ENV_PREFIXES):
            continue
        if upper in _SAFE_ENGINE_AMBIENT_EXACT or upper.startswith("LC_"):
            cleaned[key] = value
    if extra_controlled_env:
        for key, value in extra_controlled_env.items():
            cleaned[str(key)] = str(value)
    return cleaned


def _validate_benign_scalar(
    flag: str,
    raw_value: str,
    spec: tuple[Literal["int", "float"], float, float],
) -> str:
    if not raw_value or _has_control_chars(raw_value) or any(ch.isspace() for ch in raw_value):
        raise ModelEngineError("local_model_arg_forbidden", f"invalid value for {flag}: {raw_value!r}")
    kind, low, high = spec
    if kind == "int":
        if not _INT_LITERAL_RE.fullmatch(raw_value):
            raise ModelEngineError("local_model_arg_forbidden", f"{flag} requires an integer value, got {raw_value!r}")
        ival = int(raw_value)
        if not (int(low) <= ival <= int(high)):
            raise ModelEngineError(
                "local_model_arg_forbidden",
                f"{flag} value {ival} out of allowed range [{int(low)}, {int(high)}]",
            )
        return str(ival)
    if not _FLOAT_LITERAL_RE.fullmatch(raw_value):
        raise ModelEngineError("local_model_arg_forbidden", f"{flag} requires a numeric value, got {raw_value!r}")
    fval = float(raw_value)
    if not math.isfinite(fval) or not (low <= fval <= high):
        raise ModelEngineError(
            "local_model_arg_forbidden",
            f"{flag} value {fval} out of allowed range [{low}, {high}]",
        )
    return raw_value


def validate_operator_extra_args(
    args: Sequence[str],
    *,
    engine: str = "llama.cpp",
    posture: str = "standard",
    sensitive_egress: bool = False,
) -> tuple[str, ...]:
    """Validate ``operator_extra_args[]`` against posture, sensitive_egress, and closed allowlist."""
    canonical_engine = normalize_engine_name(engine)
    raw_list = list(args)
    if not raw_list:
        return ()

    if sensitive_egress or posture == "hardened":
        raise ModelEngineError(
            "local_model_arg_forbidden",
            "operator_extra_args are forbidden when sensitive_egress=true or security_posture=hardened",
        )

    if canonical_engine == "llama.cpp":
        bool_flags = _LLAMA_BENIGN_BOOL_FLAGS
        value_flags = _LLAMA_BENIGN_VALUE_FLAGS
    else:
        bool_flags = _OTHER_ENGINE_BENIGN_BOOL_FLAGS[canonical_engine]
        value_flags = _OTHER_ENGINE_BENIGN_VALUE_FLAGS[canonical_engine]

    compiled: list[str] = []
    idx = 0
    total = len(raw_list)
    while idx < total:
        token = raw_list[idx]
        if not isinstance(token, str) or not token or _has_control_chars(token):
            raise ModelEngineError("local_model_arg_forbidden", f"invalid operator_extra_args token: {token!r}")
        if not token.startswith("-"):
            raise ModelEngineError(
                "local_model_arg_forbidden",
                f"positional or bare argument {token!r} is forbidden in operator_extra_args",
            )

        flag, has_eq, eq_val = token.partition("=")
        low_flag = flag.lower()

        if canonical_engine == "llama.cpp":
            if low_flag in FORBIDDEN_LLAMA_FLAGS or any(
                low_flag.startswith(pref) for pref in FORBIDDEN_LLAMA_FLAG_PREFIXES
            ):
                raise ModelEngineError(
                    "local_model_arg_forbidden",
                    f"forbidden llama-server flag in operator_extra_args: {flag!r}",
                )

        if low_flag in bool_flags:
            if has_eq:
                raise ModelEngineError(
                    "local_model_arg_forbidden",
                    f"boolean flag {flag!r} does not accept an inline value",
                )
            compiled.append(low_flag)
            idx += 1
            continue

        if low_flag in value_flags:
            spec = value_flags[low_flag]
            if has_eq:
                clean_val = _validate_benign_scalar(low_flag, eq_val, spec)
                compiled.extend([low_flag, clean_val])
                idx += 1
            else:
                if idx + 1 >= total:
                    raise ModelEngineError(
                        "local_model_arg_forbidden",
                        f"flag {flag!r} requires a value in operator_extra_args",
                    )
                next_val = raw_list[idx + 1]
                if not isinstance(next_val, str):
                    raise ModelEngineError("local_model_arg_forbidden", f"invalid value for {flag!r}")
                clean_val = _validate_benign_scalar(low_flag, next_val, spec)
                compiled.extend([low_flag, clean_val])
                idx += 2
            continue

        raise ModelEngineError(
            "local_model_arg_forbidden",
            f"flag {flag!r} is not in the closed benign allowlist for {canonical_engine}",
        )

    return tuple(compiled)


# ---------------------------------------------------------------------------
# Symlink-and-Target Custody & Hardened Closure Copy
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExecutableCustody:
    """Verified custody and SHA-256 identity of an inference engine executable."""

    declared_path: Path
    resolved_path: Path
    sha256: str
    size: int
    symlink_chain: tuple[Path, ...] = ()


@dataclass(frozen=True)
class ExecutableClosure:
    """Verified executable closure (and optional manager-owned hardened copy)."""

    launch_executable: Path
    original_executable: Path
    executable_sha256: str
    closure_sha256: str
    closure_dir: Path | None
    copied_into_closure: bool
    lib_dir: Path | None = None
    discovered_libs: tuple[str, ...] = ()


DepCmdRunner = Callable[[Sequence[str], float], tuple[int, str, str]]

# Hang guard for otool, readelf and ldd while csk walks an engine's shared
# library closure. They answer in milliseconds on an idle machine, but a
# timeout fails closed as ``local_model_executable_untrusted``, so the guard
# has to outlast a heavily loaded machine (a running model, a build) instead
# of measuring speed.
_DEP_TOOL_TIMEOUT_SECONDS = 60.0

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_CLOSURE_LIBS = 512
_ELF_MAGIC = b"\x7fELF"
_MACHO_MAGICS: frozenset[bytes] = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }
)
_LINUX_SYSTEM_LIB_PREFIXES: tuple[str, ...] = (
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
)
_DARWIN_SYSTEM_LIB_PREFIXES: tuple[str, ...] = (
    "/usr/lib/",
    "/System/Library/",
)
_READELF_NEEDED_RE = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+\(NEEDED\)\s+Shared library:\s+\[(.*)\]\s*$",
    re.MULTILINE,
)
_READELF_RPATH_RE = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+\(RPATH\)\s+Library rpath:\s+\[(.*)\]\s*$",
    re.MULTILINE,
)
_READELF_RUNPATH_RE = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+\(RUNPATH\)\s+Library runpath:\s+\[(.*)\]\s*$",
    re.MULTILINE,
)
_READELF_DYNAMIC_HEADER_RE = re.compile(r"^\s*Dynamic section at offset \S+ contains (\d+) entries:\s*$")
_READELF_DYNAMIC_TABLE_HDR_RE = re.compile(r"^\s*Tag\s+Type\s+Name/Value\s*$")
_READELF_DYNAMIC_ENTRY_RE = re.compile(r"^\s*0x[0-9a-fA-F]+\s+\(")
_READELF_TAG_LINE_RE = re.compile(r"^\s*0x[0-9a-fA-F]+\s+\((NEEDED|RPATH|RUNPATH)\)(?:\s|$)")
_OTOOL_RPATH_OFFSET_RE = re.compile(r"^(.*) \(offset \d+\)$")

_ELF_PT_LOAD = 1
_ELF_PT_DYNAMIC = 2
_ELF_DT_NULL = 0
_ELF_DT_NEEDED = 1
_ELF_DT_STRTAB = 5
_ELF_DT_STRSZ = 10
_ELF_DT_RPATH = 15
_ELF_DT_RUNPATH = 29
_ELF_MAX_PHNUM = 4096
_ELF_MAX_DYNAMIC_BYTES = 16 * 1024 * 1024
_ELF_MAX_STRTAB_BYTES = 32 * 1024 * 1024

_MACHO_LC_SEGMENT = 0x1
_MACHO_LC_CODE_SIGNATURE = 0x1D
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_MACHO_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_MACHO_CS_RESTRICT = 0x00000800
_MACHO_CS_RUNTIME = 0x00010000
_MACHO_CS_HARDENED_FLAGS = _MACHO_CS_RUNTIME | _MACHO_CS_RESTRICT


def _check_single_dir_mode(
    st: os.stat_result,
    dir_path: Path,
    *,
    allowed_uids: set[int],
    trusted_gids: set[int],
    is_leaf_parent: bool,
    context: str,
) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"{context}: ancestor is not a directory: {dir_path}",
        )
    if os.name == "posix":
        if st.st_uid not in allowed_uids:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"{context}: directory {dir_path} owned by untrusted uid {st.st_uid}",
            )
        # Allow a root-owned sticky strict ancestor (e.g. /tmp -> /tmp/pytest-.../bin)
        # because S_ISVTX prevents non-owners from renaming or unlinking child dirs;
        # NEVER allow world-writable leaf parents or non-sticky world-writable ancestors.
        is_root_sticky_ancestor = (
            not is_leaf_parent
            and st.st_uid == 0
            and bool(st.st_mode & stat.S_ISVTX)
        )
        if not is_root_sticky_ancestor:
            if st.st_mode & 0o002:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"{context}: directory {dir_path} is world-writable",
                )
            if (st.st_mode & 0o020) and st.st_gid not in trusted_gids:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"{context}: directory {dir_path} is writable by untrusted group {st.st_gid}",
                )


def _check_ancestors_custody(
    dir_path: Path,
    *,
    allowed_uids: set[int],
    trusted_gids: set[int],
    context: str,
    leaf_is_parent: bool = True,
    _depth: int = 0,
) -> Path:
    """Walk EVERY ancestor component from filesystem root to ``dir_path``.

    Verifies symlink ownership (``lstat().st_uid``) and directory owner/mode on
    every intermediate component and symlink target, returning the verified
    resolved directory path.
    """
    if _depth > _MAX_SYMLINK_HOPS:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"{context}: ancestor symlink depth exceeded at {dir_path}",
        )
    abs_dir = dir_path if dir_path.is_absolute() else dir_path.absolute()
    parts = abs_dir.parts
    if not parts:
        raise ModelEngineError("local_model_executable_untrusted", f"{context}: empty directory path")

    cur = Path(parts[0])
    try:
        root_st = cur.lstat()
    except OSError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"{context}: cannot stat root directory {cur}: {exc}",
        ) from exc
    _check_single_dir_mode(
        root_st,
        cur,
        allowed_uids=allowed_uids,
        trusted_gids=trusted_gids,
        is_leaf_parent=(leaf_is_parent and len(parts) == 1),
        context=context,
    )

    tail = parts[1:]
    for idx, part in enumerate(tail):
        is_leaf = leaf_is_parent and (idx == len(tail) - 1)
        if part in {"", "."}:
            continue
        if part == "..":
            cur = cur.parent
            try:
                st = cur.lstat()
            except OSError as exc:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"{context}: cannot stat parent directory {cur}: {exc}",
                ) from exc
            _check_single_dir_mode(
                st,
                cur,
                allowed_uids=allowed_uids,
                trusted_gids=trusted_gids,
                is_leaf_parent=is_leaf,
                context=context,
            )
            continue

        cur = cur / part
        try:
            lst = cur.lstat()
        except OSError as exc:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"{context}: cannot stat ancestor directory {cur}: {exc}",
            ) from exc

        if stat.S_ISLNK(lst.st_mode) or bool(getattr(lst, "st_reparse_tag", 0)):
            if os.name == "posix" and lst.st_uid not in allowed_uids:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"{context}: ancestor symlink {cur} owned by untrusted uid {lst.st_uid}",
                )
            try:
                raw_target = os.readlink(cur)
            except OSError as exc:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"{context}: cannot read ancestor symlink {cur}: {exc}",
                ) from exc
            target_path = Path(raw_target)
            if not target_path.is_absolute():
                target_path = cur.parent / target_path
            cur = _check_ancestors_custody(
                target_path,
                allowed_uids=allowed_uids,
                trusted_gids=trusted_gids,
                context=context,
                leaf_is_parent=False,
                _depth=_depth + 1,
            )
            if is_leaf:
                try:
                    leaf_st = cur.lstat()
                except OSError as exc:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"{context}: cannot stat resolved directory {cur}: {exc}",
                    ) from exc
                _check_single_dir_mode(
                    leaf_st,
                    cur,
                    allowed_uids=allowed_uids,
                    trusted_gids=trusted_gids,
                    is_leaf_parent=True,
                    context=context,
                )
            continue

        _check_single_dir_mode(
            lst,
            cur,
            allowed_uids=allowed_uids,
            trusted_gids=trusted_gids,
            is_leaf_parent=is_leaf,
            context=context,
        )

    return cur


def _check_parent_dir_custody(
    dir_path: Path,
    *,
    allowed_uids: set[int],
    trusted_gids: set[int],
    context: str,
) -> Path:
    return _check_ancestors_custody(
        dir_path,
        allowed_uids=allowed_uids,
        trusted_gids=trusted_gids,
        context=context,
    )


def _hash_regular_file_nofollow(
    path: Path,
    *,
    require_executable: bool,
    allowed_uids: set[int],
    trusted_gids: set[int],
    require_single_link: bool = False,
    error_code: str = "local_model_executable_untrusted",
) -> tuple[str, int]:
    try:
        linfo = path.lstat()
    except FileNotFoundError as exc:
        raise ModelEngineError("local_model_engine_missing", f"executable not found: {path}") from exc
    except OSError as exc:
        raise ModelEngineError(error_code, f"cannot inspect {path}: {exc}") from exc
    if stat.S_ISLNK(linfo.st_mode) or bool(getattr(linfo, "st_reparse_tag", 0)):
        raise ModelEngineError(error_code, f"unexpected symlink at final target: {path}")
    if not stat.S_ISREG(linfo.st_mode):
        raise ModelEngineError(error_code, f"target must be a regular file: {path}")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ModelEngineError(error_code, f"symlink race refused: {path}") from exc
        raise ModelEngineError(error_code, f"cannot open {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelEngineError(error_code, f"non-regular file refused: {path}")
        if require_single_link and st.st_nlink != 1:
            raise ModelEngineError(
                error_code,
                f"closure file {path} must have st_nlink == 1 (got {st.st_nlink})",
            )
        if os.name == "posix":
            if st.st_uid not in allowed_uids:
                raise ModelEngineError(
                    error_code,
                    f"file {path} owned by untrusted uid {st.st_uid}",
                )
            if st.st_mode & 0o002:
                raise ModelEngineError(
                    error_code,
                    f"file {path} is world-writable",
                )
            if (st.st_mode & 0o020) and st.st_gid not in trusted_gids:
                raise ModelEngineError(
                    error_code,
                    f"file {path} is writable by untrusted group {st.st_gid}",
                )
            if require_executable and (st.st_mode & 0o111) == 0:
                raise ModelEngineError(
                    error_code,
                    f"file {path} is not executable",
                )
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, _CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            hasher.update(chunk)
        return hasher.hexdigest(), total
    finally:
        os.close(fd)


def verify_executable_custody(
    executable: Path | str,
    *,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    require_executable: bool = True,
) -> ExecutableCustody:
    """Verify ancestor, symlink-chain, and target custody (owner, permissions, regular executable)."""
    declared = Path(executable).expanduser()
    if not declared.is_absolute():
        declared = declared.absolute()

    if allowed_uids is not None:
        eff_uids = set(allowed_uids)
    elif sys.platform != "win32" and os.name == "posix":
        eff_uids = {0, os.geteuid()} if allow_owner_custody else {0}
    else:
        eff_uids = {0}
    trusted_gids = set(_TRUSTED_ADMIN_GIDS)
    if sys.platform != "win32" and os.name == "posix" and allow_owner_custody:
        trusted_gids.add(os.getegid())

    chain: list[Path] = []
    visited: set[Path] = set()
    current = declared

    for _hop in range(_MAX_SYMLINK_HOPS + 1):
        if current.name in {"", ".", ".."}:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"invalid executable path component: {current}",
            )
        verified_parent = _check_ancestors_custody(
            current.parent,
            allowed_uids=eff_uids,
            trusted_gids=trusted_gids,
            context="executable custody",
        )
        candidate = verified_parent / current.name
        try:
            info = candidate.lstat()
        except FileNotFoundError as exc:
            raise ModelEngineError("local_model_engine_missing", f"executable not found: {candidate}") from exc
        except OSError as exc:
            raise ModelEngineError("local_model_executable_untrusted", f"cannot stat {candidate}: {exc}") from exc

        if stat.S_ISLNK(info.st_mode):
            if os.name == "posix" and info.st_uid not in eff_uids:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"symlink {candidate} owned by untrusted uid {info.st_uid}",
                )
            if candidate in visited or len(chain) >= _MAX_SYMLINK_HOPS:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"symlink loop or excessive depth at {candidate}",
                )
            visited.add(candidate)
            chain.append(current)
            raw_target = os.readlink(candidate)
            next_path = Path(raw_target)
            if not next_path.is_absolute():
                next_path = verified_parent / next_path
            current = next_path
            continue

        digest, size = _hash_regular_file_nofollow(
            candidate,
            require_executable=require_executable,
            allowed_uids=eff_uids,
            trusted_gids=trusted_gids,
        )
        return ExecutableCustody(
            declared_path=declared,
            resolved_path=candidate,
            sha256=digest,
            size=size,
            symlink_chain=tuple(chain),
        )

    raise ModelEngineError("local_model_executable_untrusted", f"symlink depth exceeded for {declared}")


def _inspect_executable_format(path: Path) -> Literal["elf", "macho", "pe", "script", "unknown"]:
    """Inspect leading magic bytes of a regular file via ``O_NOFOLLOW``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ModelEngineError("local_model_executable_untrusted", f"cannot inspect executable header {path}: {exc}") from exc
    try:
        head = os.read(fd, 8)
    finally:
        os.close(fd)
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(_ELF_MAGIC):
        return "elf"
    if len(head) >= 4 and head[:4] in _MACHO_MAGICS:
        return "macho"
    if head.startswith(b"MZ"):
        return "pe"
    return "unknown"


def _require_native_executable(path: Path) -> Literal["elf", "macho", "pe"]:
    fmt = _inspect_executable_format(path)
    if fmt == "script":
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"script engines (#!) are refused in hardened posture: {path}",
        )
    if fmt == "unknown":
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"non-native executable refused in hardened posture: {path}",
        )
    return fmt


def _minimal_tool_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("LC_ALL", "C")
    return env


def _default_dep_cmd_runner(argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_minimal_tool_env(),
            check=False,
        )
        return int(proc.returncode), proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _is_linux_system_lib(raw_path: str) -> bool:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        return False
    norm = posixpath.normpath(raw_path)
    return any(norm.startswith(pref) for pref in _LINUX_SYSTEM_LIB_PREFIXES)


def _is_darwin_system_lib(raw_path: str) -> bool:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        return False
    norm = posixpath.normpath(raw_path)
    return any(norm.startswith(pref) for pref in _DARWIN_SYSTEM_LIB_PREFIXES)


def _elf_vaddr_to_file_offset(
    vaddr: int,
    size: int,
    pt_loads: Sequence[tuple[int, int, int]],
    *,
    binary_path: Path,
    label: str,
) -> int:
    """Translate a virtual address span ``[vaddr, vaddr + size)`` via ``PT_LOAD``."""
    matches: list[int] = []
    for p_vaddr, p_offset, p_filesz in pt_loads:
        if p_vaddr <= vaddr:
            delta = vaddr - p_vaddr
            if delta + size <= p_filesz:
                matches.append(p_offset + delta)
    if len(matches) != 1:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"ELF {label} in {binary_path} does not map uniquely within a PT_LOAD segment",
        )
    return matches[0]


def _extract_elf_dyn_string(
    strtab: bytes,
    offset: int,
    *,
    binary_path: Path,
    tag_name: str,
) -> str:
    """Extract and strictly validate one NUL-terminated UTF-8 string from ``DT_STRTAB``."""
    if offset < 0 or offset >= len(strtab):
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"ELF {tag_name} string offset {offset} out of DT_STRTAB bounds in {binary_path}",
        )
    end = strtab.find(b"\x00", offset)
    if end == -1:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"unterminated ELF {tag_name} string in {binary_path}",
        )
    raw = strtab[offset:end]
    if b"\n" in raw or b"\r" in raw:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"ELF {tag_name} string contains newline characters in {binary_path}",
        )
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"ELF {tag_name} string is not valid UTF-8 in {binary_path}",
        ) from exc
    if _has_control_chars(decoded):
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"ELF {tag_name} string contains control characters in {binary_path}",
        )
    return decoded


def _parse_elf_dynamic_binary(path: Path) -> tuple[list[str], list[str], list[str], bool]:
    """Parse ELF32/ELF64 ``PT_DYNAMIC`` directly in pure Python.

    Returns ``(needed, raw_rpaths, raw_runpaths, is_static)``. Fails closed with
    ``ModelEngineError("local_model_executable_untrusted", ...)`` on truncated,
    malformed, out-of-bounds, or non-UTF-8/newline-bearing dynamic entries.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"cannot open ELF binary {path}: {exc}",
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"ELF target is not a regular file: {path}",
            )
        file_size = st.st_size
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            if file_size < 52:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF header in {path}",
                )
            ident = fh.read(16)
            if len(ident) != 16 or ident[:4] != _ELF_MAGIC:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"invalid ELF magic in {path}",
                )
            ei_class = ident[4]
            ei_data = ident[5]
            ei_version = ident[6]
            if ei_class not in (1, 2):
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unsupported ELF class {ei_class} in {path}",
                )
            if ei_data == 1:
                endian = "<"
            elif ei_data == 2:
                endian = ">"
            else:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unsupported ELF endianness {ei_data} in {path}",
                )
            if ei_version != 1:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unsupported ELF version {ei_version} in {path}",
                )

            is_64 = ei_class == 2
            ehdr_size = 64 if is_64 else 52
            min_phentsize = 56 if is_64 else 32
            dyn_entry_size = 16 if is_64 else 8
            if file_size < ehdr_size:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF header in {path}",
                )
            rest_hdr = fh.read(ehdr_size - 16)
            if len(rest_hdr) != ehdr_size - 16:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF header in {path}",
                )

            if is_64:
                (
                    _e_type,
                    _e_machine,
                    _e_version,
                    _e_entry,
                    e_phoff,
                    _e_shoff,
                    _e_flags,
                    _e_ehsize,
                    e_phentsize,
                    e_phnum,
                    _e_shentsize,
                    _e_shnum,
                    _e_shstrndx,
                ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", rest_hdr, 0)
            else:
                (
                    _e_type,
                    _e_machine,
                    _e_version,
                    _e_entry,
                    e_phoff,
                    _e_shoff,
                    _e_flags,
                    _e_ehsize,
                    e_phentsize,
                    e_phnum,
                    _e_shentsize,
                    _e_shnum,
                    _e_shstrndx,
                ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", rest_hdr, 0)

            if e_phnum == 0:
                if e_phoff != 0:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"malformed ELF header (e_phnum=0 with non-zero e_phoff) in {path}",
                    )
                return [], [], [], True

            if e_phnum > _ELF_MAX_PHNUM:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"excessive ELF program header count {e_phnum} in {path}",
                )
            if e_phentsize < min_phentsize or e_phentsize > 1024:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"invalid ELF program header size {e_phentsize} in {path}",
                )
            phdr_table_bytes = e_phnum * e_phentsize
            if e_phoff < ehdr_size or e_phoff + phdr_table_bytes > file_size:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF program header table out of bounds in {path}",
                )

            fh.seek(e_phoff)
            phdr_buf = fh.read(phdr_table_bytes)
            if len(phdr_buf) != phdr_table_bytes:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF program header table in {path}",
                )

            pt_loads: list[tuple[int, int, int]] = []
            pt_dynamic: tuple[int, int, int] | None = None
            for idx in range(e_phnum):
                off = idx * e_phentsize
                if is_64:
                    p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                        struct.unpack_from(f"{endian}IIQQQQQQ", phdr_buf, off)
                    )
                else:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_flags, _p_align = (
                        struct.unpack_from(f"{endian}IIIIIIII", phdr_buf, off)
                    )
                if p_type == _ELF_PT_LOAD:
                    if p_offset + p_filesz > file_size or (p_memsz > 0 and p_filesz > p_memsz):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"ELF PT_LOAD segment out of bounds in {path}",
                        )
                    if p_filesz > 0:
                        pt_loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == _ELF_PT_DYNAMIC:
                    if pt_dynamic is not None:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"duplicate ELF PT_DYNAMIC segment in {path}",
                        )
                    if (
                        p_filesz < dyn_entry_size
                        or p_filesz > _ELF_MAX_DYNAMIC_BYTES
                        or p_filesz % dyn_entry_size != 0
                        or p_offset + p_filesz > file_size
                        or (p_memsz > 0 and p_filesz > p_memsz)
                    ):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"malformed or out-of-bounds ELF PT_DYNAMIC segment in {path}",
                        )
                    pt_dynamic = (p_vaddr, p_offset, p_filesz)

            if pt_dynamic is None:
                return [], [], [], True

            dyn_vaddr, dyn_offset, dyn_filesz = pt_dynamic
            if not pt_loads:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF binary has PT_DYNAMIC without PT_LOAD segments: {path}",
                )
            mapped_dyn_offset = _elf_vaddr_to_file_offset(
                dyn_vaddr,
                dyn_filesz,
                pt_loads,
                binary_path=path,
                label="PT_DYNAMIC",
            )
            if mapped_dyn_offset != dyn_offset:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF PT_DYNAMIC vaddr/offset mismatch in {path}",
                )

            fh.seek(dyn_offset)
            dyn_buf = fh.read(dyn_filesz)
            if len(dyn_buf) != dyn_filesz:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF PT_DYNAMIC segment in {path}",
                )

            dyn_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            needed_offsets: list[int] = []
            rpath_offsets: list[int] = []
            runpath_offsets: list[int] = []
            strtab_vaddr: int | None = None
            strsz: int | None = None
            saw_dt_null = False

            for off in range(0, dyn_filesz, dyn_entry_size):
                d_tag, d_val = struct.unpack_from(dyn_fmt, dyn_buf, off)
                if d_tag == _ELF_DT_NULL:
                    saw_dt_null = True
                    break
                if d_tag == _ELF_DT_NEEDED:
                    needed_offsets.append(int(d_val))
                elif d_tag == _ELF_DT_RPATH:
                    rpath_offsets.append(int(d_val))
                elif d_tag == _ELF_DT_RUNPATH:
                    runpath_offsets.append(int(d_val))
                elif d_tag == _ELF_DT_STRTAB:
                    if strtab_vaddr is not None:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"duplicate ELF DT_STRTAB in {path}",
                        )
                    strtab_vaddr = int(d_val)
                elif d_tag == _ELF_DT_STRSZ:
                    if strsz is not None:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"duplicate ELF DT_STRSZ in {path}",
                        )
                    strsz = int(d_val)

            if not saw_dt_null:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF PT_DYNAMIC missing DT_NULL terminator in {path}",
                )

            has_string_refs = bool(needed_offsets or rpath_offsets or runpath_offsets)
            if not has_string_refs and strtab_vaddr is None and strsz is None:
                return [], [], [], False

            if strtab_vaddr is None or strsz is None:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF PT_DYNAMIC missing DT_STRTAB or DT_STRSZ in {path}",
                )
            if strsz > _ELF_MAX_STRTAB_BYTES:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF DT_STRSZ exceeds maximum limit in {path}",
                )
            if strsz == 0:
                if has_string_refs:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"ELF DT_STRSZ is zero despite dynamic string references in {path}",
                    )
                return [], [], [], False

            strtab_offset = _elf_vaddr_to_file_offset(
                strtab_vaddr,
                strsz,
                pt_loads,
                binary_path=path,
                label="DT_STRTAB",
            )
            if strtab_offset + strsz > file_size:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ELF DT_STRTAB extends past EOF in {path}",
                )
            fh.seek(strtab_offset)
            strtab_bytes = fh.read(strsz)
            if len(strtab_bytes) != strsz:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated ELF DT_STRTAB in {path}",
                )

            needed = [
                _extract_elf_dyn_string(strtab_bytes, o, binary_path=path, tag_name="DT_NEEDED")
                for o in needed_offsets
            ]
            raw_rpaths = [
                _extract_elf_dyn_string(strtab_bytes, o, binary_path=path, tag_name="DT_RPATH")
                for o in rpath_offsets
            ]
            raw_runpaths = [
                _extract_elf_dyn_string(strtab_bytes, o, binary_path=path, tag_name="DT_RUNPATH")
                for o in runpath_offsets
            ]
            return needed, raw_rpaths, raw_runpaths, False
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_readelf_dynamic(stdout: str, *, binary_path: Path) -> tuple[list[str], list[str], list[str]]:
    """Parse ``readelf -W -d`` dynamic entries strictly using line-anchored patterns."""
    if "\r" in stdout:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"unexpected carriage return in readelf dynamic output for {binary_path}",
        )
    needed: list[str] = []
    raw_rpaths: list[str] = []
    raw_runpaths: list[str] = []
    expected_entries: int | None = None
    observed_entries = 0
    in_table = False

    for line in stdout.splitlines():
        if not line.strip():
            continue
        hdr_match = _READELF_DYNAMIC_HEADER_RE.match(line)
        if hdr_match:
            if expected_entries is not None:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"duplicate readelf dynamic section header for {binary_path}",
                )
            expected_entries = int(hdr_match.group(1))
            observed_entries = 0
            in_table = False
            continue
        if _READELF_DYNAMIC_TABLE_HDR_RE.match(line):
            if in_table:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"duplicate readelf dynamic table header for {binary_path}",
                )
            in_table = True
            continue
        if _READELF_DYNAMIC_ENTRY_RE.match(line):
            if expected_entries is not None and not in_table:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"readelf dynamic entry appeared before table header for {binary_path}",
                )
            observed_entries += 1
            tag_match = _READELF_TAG_LINE_RE.match(line)
            if tag_match:
                tag = tag_match.group(1)
                if tag == "NEEDED":
                    m = _READELF_NEEDED_RE.match(line)
                    if not m:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"malformed readelf NEEDED entry in {binary_path}",
                        )
                    needed.append(m.group(1))
                elif tag == "RPATH":
                    m = _READELF_RPATH_RE.match(line)
                    if not m:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"malformed readelf RPATH entry in {binary_path}",
                        )
                    raw_rpaths.append(m.group(1))
                elif tag == "RUNPATH":
                    m = _READELF_RUNPATH_RE.match(line)
                    if not m:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"malformed readelf RUNPATH entry in {binary_path}",
                        )
                    raw_runpaths.append(m.group(1))
            continue
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"unexpected line in readelf dynamic section for {binary_path}",
        )

    if expected_entries is not None and observed_entries != expected_entries:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"readelf dynamic entry count mismatch for {binary_path}: "
            f"expected {expected_entries}, observed {observed_entries}",
        )
    return needed, raw_rpaths, raw_runpaths


def _is_safe_closure_rpath_entry(raw_entry: str) -> bool:
    """Return True iff every colon-separated DT_RPATH/DT_RUNPATH entry stays within closure ``$ORIGIN``/``$ORIGIN/../lib``."""
    if not raw_entry or "\n" in raw_entry or "\r" in raw_entry or "\x00" in raw_entry:
        return False
    for item in raw_entry.split(":"):
        if not item or item != item.strip():
            return False
        norm = item.replace("${ORIGIN}", "$ORIGIN")
        while len(norm) > 1 and norm.endswith("/"):
            norm = norm[:-1]
        if norm not in {"$ORIGIN", "$ORIGIN/../lib"}:
            return False
    return True


def _expand_origin_rpaths(raw_entries: Sequence[str], loader_dir: Path) -> list[str]:
    expanded: list[str] = []
    origin = str(loader_dir)
    for entry in raw_entries:
        for item in entry.split(":"):
            tok = item.strip()
            if not tok:
                continue
            tok = tok.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
            if not os.path.isabs(tok):
                tok = os.path.join(origin, tok)
            norm = os.path.normpath(tok)
            if norm not in expanded:
                expanded.append(norm)
    return expanded


def _parse_ldd_output(stdout: str, stderr: str, *, binary_path: Path) -> tuple[dict[str, str], list[str], bool]:
    """Parse ``ldd`` output into ``(soname_to_path, extra_abs_paths, is_static)``."""
    combined = f"{stdout}\n{stderr}".lower()
    if "not a dynamic executable" in combined or "statically linked" in combined:
        return {}, [], True
    resolved_map: dict[str, str] = {}
    extra_abs: list[str] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "=>" in line:
            left, _, right = line.partition("=>")
            soname = left.strip()
            rhs = right.strip()
            if rhs.startswith("not found"):
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unresolved shared library {soname!r} for {binary_path}",
                )
            path_part = rhs.split(" (", 1)[0].strip()
            if path_part and os.path.isabs(path_part):
                resolved_map[soname] = path_part
        else:
            path_part = line.split(" (", 1)[0].strip()
            if path_part.startswith(("linux-vdso", "linux-gate")):
                continue
            if os.path.isabs(path_part):
                extra_abs.append(path_part)
    return resolved_map, extra_abs, False


def _validate_closure_lib_rel(lib_rel: str, *, allow_subpaths: bool) -> str:
    if not allow_subpaths:
        if not identifiers.is_portable_component(lib_rel):
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"unsafe shared library name {lib_rel!r}",
            )
        return lib_rel
    try:
        validated = validate_rel_posix_path(lib_rel, code="model_manifest_invalid")
    except ModelFetcherError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"unsafe shared library subpath {lib_rel!r}: {exc.detail or exc}",
        ) from exc
    for part in validated.split("/"):
        if not identifiers.is_portable_component(part):
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"unsafe shared library component {part!r} in {lib_rel!r}",
            )
    return validated


def _verify_dependency_custody(
    candidate_path: Path,
    *,
    allow_owner_custody: bool,
    allowed_uids: set[int] | None,
) -> ExecutableCustody:
    if not os.path.lexists(candidate_path):
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"missing shared library dependency at {candidate_path}",
        )
    try:
        return verify_executable_custody(
            candidate_path,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
            require_executable=False,
        )
    except ModelEngineError as exc:
        if exc.code == "local_model_engine_missing":
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"missing shared library dependency at {candidate_path}",
            ) from exc
        raise


def _record_discovered_lib(
    discovered: dict[str, Path],
    discovered_custodies: dict[str, ExecutableCustody],
    lib_rel: str,
    candidate_path: Path,
    *,
    allow_owner_custody: bool,
    allowed_uids: set[int] | None,
    allow_subpaths: bool = False,
    verified_custody: ExecutableCustody | None = None,
) -> ExecutableCustody:
    clean_rel = _validate_closure_lib_rel(lib_rel, allow_subpaths=allow_subpaths)
    cust = (
        verified_custody
        if verified_custody is not None
        else _verify_dependency_custody(
            candidate_path,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
        )
    )
    existing = discovered_custodies.get(clean_rel)
    if existing is not None and existing.resolved_path != cust.resolved_path:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"conflicting shared library path {clean_rel!r}: {existing.resolved_path} vs {cust.resolved_path}",
        )
    discovered[clean_rel] = candidate_path
    discovered_custodies[clean_rel] = cust
    if len(discovered) > _MAX_CLOSURE_LIBS:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"shared library closure exceeds {_MAX_CLOSURE_LIBS} libraries",
        )
    return cust


def _discover_linux_shared_libs(
    root_exe: Path,
    run_cmd: DepCmdRunner,
    which_fn: Callable[[str], str | None],
    *,
    injected_runner: bool,
    allow_owner_custody: bool,
    allowed_uids: set[int] | None,
    strict_rpath: bool,
) -> tuple[dict[str, Path], dict[str, ExecutableCustody]]:
    readelf_bin = "readelf" if injected_runner else None
    ldd_bin = "ldd" if injected_runner else which_fn("ldd")

    discovered: dict[str, Path] = {}
    discovered_custodies: dict[str, ExecutableCustody] = {}
    root_real = root_exe.resolve()
    root_rpaths: list[str] = []
    visited: set[Path] = set()
    queue: list[Path] = [root_real]

    while queue:
        cur = queue.pop(0)
        cur_real = cur.resolve()
        if cur_real in visited:
            continue
        visited.add(cur_real)

        needed: list[str] = []
        raw_rpaths: list[str] = []
        raw_runpaths: list[str] = []
        cur_rpaths: list[str] = []
        used_dynamic = False
        is_static = False

        if injected_runner and readelf_bin:
            rc, out, err = run_cmd([readelf_bin, "-W", "-d", str(cur)], _DEP_TOOL_TIMEOUT_SECONDS)
            if rc == 0:
                used_dynamic = True
                if out.strip().lower() == "there is no dynamic section in this file.":
                    is_static = True
                else:
                    needed, raw_rpaths, raw_runpaths = _parse_readelf_dynamic(out, binary_path=cur)
            elif not (rc == 127 and ldd_bin and not strict_rpath):
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"readelf -W -d failed for {cur}: {err.strip() or out.strip()}",
                )
        else:
            needed, raw_rpaths, raw_runpaths, is_static = _parse_elf_dynamic_binary(cur)
            used_dynamic = True

        if is_static:
            continue

        if used_dynamic:
            if strict_rpath:
                for soname in needed:
                    if not soname or "\x00" in soname or "\n" in soname or "\r" in soname or "\\" in soname:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"ELF binary {cur} defines invalid DT_NEEDED entry {soname!r}",
                        )
                    if "/" in soname and not _is_linux_system_lib(soname):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"ELF binary {cur} defines path-qualified DT_NEEDED {soname!r} "
                            "outside system library directories",
                        )
                for rp_entry in raw_rpaths:
                    if not _is_safe_closure_rpath_entry(rp_entry):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"ELF binary {cur} defines DT_RPATH outside closure ({rp_entry!r})",
                        )
                for rp_entry in raw_runpaths:
                    if not _is_safe_closure_rpath_entry(rp_entry):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"ELF binary {cur} defines DT_RUNPATH outside closure ({rp_entry!r})",
                        )
            raw_effective = raw_runpaths if raw_runpaths else raw_rpaths
            cur_rpaths = _expand_origin_rpaths(raw_effective, cur.parent)
            if cur_real == root_real:
                root_rpaths = list(cur_rpaths)

        search_dirs = list(dict.fromkeys([*cur_rpaths, *root_rpaths]))
        resolved_for_cur: dict[str, Path] = {}
        unresolved: list[str] = []
        for soname in needed:
            hit: Path | None = None
            if os.path.isabs(soname):
                hit = Path(soname)
            else:
                for rdir in search_dirs:
                    cand = Path(rdir) / soname
                    if os.path.lexists(cand):
                        hit = cand
                        break
            if hit is not None:
                resolved_for_cur[soname] = hit
            else:
                unresolved.append(soname)

        # Verify custody of all already-resolved non-system dependencies BEFORE invoking ldd.
        preverified_custodies: dict[str, ExecutableCustody] = {}
        for soname, dep_path in resolved_for_cur.items():
            if _is_linux_system_lib(str(dep_path)):
                continue
            preverified_custodies[soname] = _verify_dependency_custody(
                dep_path,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
            )

        ldd_map: dict[str, str] = {}
        ldd_extra: list[str] = []
        if not used_dynamic or unresolved:
            if not ldd_bin:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"cannot resolve Linux shared libraries for {cur}: ldd is not available",
                )
            rc_ldd, out_ldd, err_ldd = run_cmd([ldd_bin, str(cur)], _DEP_TOOL_TIMEOUT_SECONDS)
            ldd_map, ldd_extra, ldd_static = _parse_ldd_output(out_ldd, err_ldd, binary_path=cur)
            if ldd_static and not needed:
                continue
            if rc_ldd != 0 and not ldd_map and not ldd_static:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"ldd failed for {cur}: {err_ldd.strip() or out_ldd.strip()}",
                )

        if used_dynamic:
            for soname in unresolved:
                ldd_hit = ldd_map.get(soname)
                if not ldd_hit:
                    for extra_abs in ldd_extra:
                        if _is_linux_system_lib(extra_abs) and posixpath.basename(extra_abs) == soname:
                            ldd_hit = extra_abs
                            break
                if not ldd_hit:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"unresolved shared library {soname!r} for {cur}",
                    )
                resolved_for_cur[soname] = Path(ldd_hit)
        else:
            for soname, ldd_hit in ldd_map.items():
                resolved_for_cur[soname] = Path(ldd_hit)

        for soname, dep_path in resolved_for_cur.items():
            if _is_linux_system_lib(str(dep_path)):
                continue
            lib_name = os.path.basename(soname)
            cust = _record_discovered_lib(
                discovered,
                discovered_custodies,
                lib_name,
                dep_path,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
                verified_custody=preverified_custodies.get(soname),
            )
            if cust.resolved_path not in visited:
                queue.append(cust.resolved_path)

        for abs_path in ldd_extra:
            if _is_linux_system_lib(abs_path):
                continue
            p = Path(abs_path)
            if os.path.normpath(abs_path) == str(cur_real):
                continue
            cust = _verify_dependency_custody(
                p,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
            )
            if cust.resolved_path == cur_real:
                continue
            _record_discovered_lib(
                discovered,
                discovered_custodies,
                p.name,
                p,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
                verified_custody=cust,
            )
            if cust.resolved_path not in visited:
                queue.append(cust.resolved_path)

    return dict(sorted(discovered.items())), dict(sorted(discovered_custodies.items()))


def _macho_slice_has_cs_runtime(
    fh: Any,
    slice_off: int,
    slice_end: int,
    *,
    binary_path: Path | None = None,
) -> bool:
    """Return True if a Mach-O slice sets ``CS_RUNTIME`` (``0x10000``), ``CS_RESTRICT`` (``0x800``), or ``__RESTRICT``.

    Fails closed with ``ModelEngineError("local_model_executable_untrusted", ...)``
    on truncated, malformed, or oversized Mach-O headers or load commands.
    """
    label = str(binary_path) if binary_path is not None else "Mach-O binary"
    if slice_off < 0 or slice_off + 28 > slice_end:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"truncated Mach-O slice header in {label}",
        )
    fh.seek(slice_off)
    hdr = fh.read(min(32, slice_end - slice_off))
    if len(hdr) < 28:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"truncated Mach-O header in {label}",
        )
    magic = hdr[:4]
    if magic == b"\xfe\xed\xfa\xce":
        endian, hdr_size = ">", 28
    elif magic == b"\xce\xfa\xed\xfe":
        endian, hdr_size = "<", 28
    elif magic == b"\xfe\xed\xfa\xcf":
        endian, hdr_size = ">", 32
    elif magic == b"\xcf\xfa\xed\xfe":
        endian, hdr_size = "<", 32
    else:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"unrecognized Mach-O slice magic in {label}",
        )
    if len(hdr) < hdr_size:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"truncated 64-bit Mach-O header in {label}",
        )

    ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", hdr, 16)
    if ncmds == 0 and sizeofcmds == 0:
        return False
    if ncmds == 0 or sizeofcmds == 0:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"inconsistent Mach-O ncmds/sizeofcmds in {label}",
        )
    if ncmds > 4096:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"oversized Mach-O load command count ({ncmds}) in {label}",
        )
    if sizeofcmds > 8 * 1024 * 1024 or slice_off + hdr_size + sizeofcmds > slice_end:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"oversized or truncated Mach-O load commands in {label}",
        )

    fh.seek(slice_off + hdr_size)
    cmd_buf = fh.read(sizeofcmds)
    if len(cmd_buf) != sizeofcmds:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"truncated Mach-O load command buffer in {label}",
        )

    off = 0
    for _ in range(ncmds):
        if off + 8 > sizeofcmds:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"truncated Mach-O load command header in {label}",
            )
        cmd, cmdsize = struct.unpack_from(f"{endian}II", cmd_buf, off)
        if cmdsize < 8 or off + cmdsize > sizeofcmds:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"malformed Mach-O load command size ({cmdsize}) in {label}",
            )
        if cmd in (_MACHO_LC_SEGMENT, _MACHO_LC_SEGMENT_64):
            min_seg_size = 72 if cmd == _MACHO_LC_SEGMENT_64 else 56
            if cmdsize < min_seg_size:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"malformed Mach-O segment command size ({cmdsize}) in {label}",
                )
            segname = cmd_buf[off + 8 : off + 24].split(b"\x00", 1)[0]
            if segname == b"__RESTRICT":
                return True
        elif cmd == _MACHO_LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"malformed Mach-O LC_CODE_SIGNATURE command in {label}",
                )
            dataoff, datasize = struct.unpack_from(f"{endian}II", cmd_buf, off + 8)
            sig_start = slice_off + dataoff
            if dataoff == 0 or datasize < 12 or sig_start + datasize > slice_end:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"malformed or out-of-bounds Mach-O LC_CODE_SIGNATURE in {label}",
                )
            fh.seek(sig_start)
            sb_hdr = fh.read(16)
            if len(sb_hdr) < 12:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"truncated Mach-O code signature header in {label}",
                )
            sb_magic, sb_len, sb_third = struct.unpack_from(">III", sb_hdr, 0)
            if sb_magic == _MACHO_CSMAGIC_CODEDIRECTORY:
                if len(sb_hdr) < 16:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"truncated Mach-O CodeDirectory in {label}",
                    )
                cd_flags = struct.unpack_from(">I", sb_hdr, 12)[0]
                if (cd_flags & _MACHO_CS_HARDENED_FLAGS) != 0:
                    return True
            elif sb_magic == _MACHO_CSMAGIC_EMBEDDED_SIGNATURE:
                count = sb_third
                if sb_len > datasize or count > 256 or 12 + count * 8 > datasize:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"malformed Mach-O SuperBlob in {label}",
                    )
                fh.seek(sig_start + 12)
                idx_buf = fh.read(count * 8)
                if len(idx_buf) != count * 8:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"truncated Mach-O SuperBlob index in {label}",
                    )
                saw_cd = False
                for i in range(count):
                    _slot_type, blob_off = struct.unpack_from(">II", idx_buf, i * 8)
                    if blob_off + 16 > datasize:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"out-of-bounds Mach-O SuperBlob entry in {label}",
                        )
                    fh.seek(sig_start + blob_off)
                    cd_hdr = fh.read(16)
                    if len(cd_hdr) < 16:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"truncated Mach-O SuperBlob member in {label}",
                        )
                    b_magic, _b_len, _b_ver, b_flags = struct.unpack_from(">IIII", cd_hdr, 0)
                    if b_magic == _MACHO_CSMAGIC_CODEDIRECTORY:
                        saw_cd = True
                        if (b_flags & _MACHO_CS_HARDENED_FLAGS) != 0:
                            return True
                if not saw_cd:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O LC_CODE_SIGNATURE lacks readable CodeDirectory in {label}",
                    )
            else:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unrecognized Mach-O LC_CODE_SIGNATURE magic in {label}",
                )
        off += cmdsize
    return False


def _macho_has_cs_runtime(path: Path) -> bool:
    """Return True if a thin or universal Mach-O sets ``CS_RUNTIME``, ``CS_RESTRICT``, or ``__RESTRICT``.

    Fails closed with ``ModelEngineError("local_model_executable_untrusted", ...)``
    on unreadable, truncated, malformed, or oversized Mach-O or Fat headers.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"cannot open Mach-O binary {path}: {exc}",
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"Mach-O target is not a regular file: {path}",
            )
        file_size = st.st_size
        if file_size < 28:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"truncated Mach-O binary {path}",
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            magic = fh.read(4)
            if magic in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}:
                return _macho_slice_has_cs_runtime(fh, 0, file_size, binary_path=path)
            if magic in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}:
                endian = ">" if magic in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"} else "<"
                is_fat64 = magic in {b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}
                cnt_raw = fh.read(4)
                if len(cnt_raw) != 4:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"truncated Mach-O Fat header in {path}",
                    )
                nfat = struct.unpack_from(f"{endian}I", cnt_raw, 0)[0]
                if not (1 <= nfat <= 64):
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"invalid Mach-O Fat slice count ({nfat}) in {path}",
                    )
                entry_size = 32 if is_fat64 else 20
                table_end = 8 + nfat * entry_size
                if table_end > file_size:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"truncated Mach-O Fat slice table in {path}",
                    )
                table = fh.read(nfat * entry_size)
                if len(table) != nfat * entry_size:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"truncated Mach-O Fat slice table in {path}",
                    )
                for i in range(nfat):
                    if is_fat64:
                        _cpu, _sub, s_off, s_size, _align, _res = struct.unpack_from(
                            f"{endian}IIQQII", table, i * entry_size
                        )
                    else:
                        _cpu, _sub, s_off, s_size, _align = struct.unpack_from(
                            f"{endian}IIIII", table, i * entry_size
                        )
                    if s_off < table_end or s_size < 28 or s_off + s_size > file_size:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"malformed or out-of-bounds Mach-O Fat slice {i} in {path}",
                        )
                    if _macho_slice_has_cs_runtime(fh, int(s_off), int(s_off + s_size), binary_path=path):
                        return True
                return False
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"unrecognized Mach-O magic in {path}",
            )
    except OSError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"error reading Mach-O binary {path}: {exc}",
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _is_safe_darwin_closure_rpath(raw_val: str, *, is_root: bool, cur_subdir: str) -> bool:
    """Return True iff a Mach-O ``LC_RPATH`` stays within the closure ``bin/`` or ``lib/`` tree."""
    if not raw_val or raw_val != raw_val.strip() or "\x00" in raw_val or "\\" in raw_val:
        return False
    val = raw_val
    while len(val) > 1 and val.endswith("/"):
        val = val[:-1]

    if val == "@executable_path":
        return True
    if val.startswith("@executable_path/"):
        rel = val[len("@executable_path/") :]
        if not rel or "//" in rel:
            return False
        norm = posixpath.normpath(rel)
        if norm in {".", "../lib"}:
            return True
        if norm.startswith("../lib/"):
            sub = norm[len("../lib/") :]
            try:
                _validate_closure_lib_rel(sub, allow_subpaths=True)
            except ModelEngineError:
                return False
            return True
        return False

    if val == "@loader_path":
        return True
    if val.startswith("@loader_path/"):
        rel = val[len("@loader_path/") :]
        if not rel or "//" in rel:
            return False
        if is_root:
            norm = posixpath.normpath(rel)
            if norm in {".", "../lib"}:
                return True
            if norm.startswith("../lib/"):
                sub = norm[len("../lib/") :]
                try:
                    _validate_closure_lib_rel(sub, allow_subpaths=True)
                except ModelEngineError:
                    return False
                return True
            return False
        joined = posixpath.normpath(posixpath.join(cur_subdir, rel)) if cur_subdir else posixpath.normpath(rel)
        if joined == ".":
            return True
        if joined.startswith(("/", "..")):
            return False
        try:
            _validate_closure_lib_rel(joined, allow_subpaths=True)
        except ModelEngineError:
            return False
        return True

    return False


def _parse_otool_rpaths_raw(stdout: str) -> list[str]:
    raw_rpaths: list[str] = []
    in_rpath = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line.startswith("cmd "):
            if in_rpath:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    "malformed otool LC_RPATH block missing path entry",
                )
            in_rpath = line == "cmd LC_RPATH"
            continue
        if in_rpath and line.startswith("path "):
            rest = line[len("path ") :]
            if " (offset " not in rest:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"malformed otool LC_RPATH path entry missing offset suffix: {line!r}",
                )
            m = _OTOOL_RPATH_OFFSET_RE.fullmatch(rest)
            if m is None:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"malformed otool LC_RPATH path entry: {line!r}",
                )
            raw_rpaths.append(m.group(1).strip())
            in_rpath = False
    if in_rpath:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            "malformed otool LC_RPATH block terminated without path entry",
        )
    return raw_rpaths


def _parse_otool_rpaths(stdout: str, *, root_dir: Path, loader_dir: Path) -> list[str]:
    rpaths: list[str] = []
    for val in _parse_otool_rpaths_raw(stdout):
        if val.startswith("@executable_path"):
            val = str(root_dir) + val[len("@executable_path") :]
        elif val.startswith("@loader_path"):
            val = str(loader_dir) + val[len("@loader_path") :]
        norm = os.path.normpath(val)
        if norm not in rpaths:
            rpaths.append(norm)
    return rpaths


def _discover_darwin_dylibs(
    root_exe: Path,
    run_cmd: DepCmdRunner,
    which_fn: Callable[[str], str | None],
    *,
    injected_runner: bool,
    allow_owner_custody: bool,
    allowed_uids: set[int] | None,
    strict_rpath: bool = True,
) -> tuple[dict[str, Path], dict[str, ExecutableCustody]]:
    otool_bin = (
        "otool"
        if injected_runner
        else (which_fn("otool") or ("/usr/bin/otool" if Path("/usr/bin/otool").is_file() else None))
    )
    if not otool_bin:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            "cannot discover macOS shared libraries: otool is not available",
        )

    discovered: dict[str, Path] = {}
    discovered_custodies: dict[str, ExecutableCustody] = {}
    root_real = root_exe.resolve()
    root_dir = root_real.parent
    root_cs_runtime = _macho_has_cs_runtime(root_real)
    root_rpaths: list[str] = []
    visited: set[Path] = set()
    queue: list[tuple[Path, str]] = [(root_real, "")]

    while queue:
        cur, cur_subdir = queue.pop(0)
        cur_real = cur.resolve()
        if cur_real in visited:
            continue
        visited.add(cur_real)

        rc_l, out_l, err_l = run_cmd([otool_bin, "-l", str(cur)], _DEP_TOOL_TIMEOUT_SECONDS)
        if rc_l != 0:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"otool -l failed for {cur}: {err_l.strip() or out_l.strip()}",
            )
        raw_rpaths = _parse_otool_rpaths_raw(out_l)
        if strict_rpath or root_cs_runtime:
            for raw_rp in raw_rpaths:
                if not _is_safe_darwin_closure_rpath(
                    raw_rp,
                    is_root=(cur_real == root_real),
                    cur_subdir=cur_subdir,
                ):
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} defines LC_RPATH outside closure ({raw_rp!r})",
                    )
        cur_rpaths = _parse_otool_rpaths(out_l, root_dir=root_dir, loader_dir=cur_real.parent)
        if cur_real == root_real:
            root_rpaths = list(cur_rpaths)

        self_id: str | None = None
        if cur_real != root_real:
            rc_d, out_d, _err_d = run_cmd([otool_bin, "-D", str(cur)], _DEP_TOOL_TIMEOUT_SECONDS)
            if rc_d == 0:
                d_lines = [ln.strip() for ln in out_d.splitlines() if ln.strip()]
                if len(d_lines) >= 2:
                    self_id = d_lines[1]

        rc_L, out_L, err_L = run_cmd([otool_bin, "-L", str(cur)], _DEP_TOOL_TIMEOUT_SECONDS)
        if rc_L != 0:
            raise ModelEngineError(
                "local_model_executable_untrusted",
                f"otool -L failed for {cur}: {err_L.strip() or out_L.strip()}",
            )
        lines = out_L.splitlines()
        search_rpaths = list(dict.fromkeys([*cur_rpaths, *root_rpaths]))
        skipped_self_id = False
        for raw_line in lines[1:]:
            if not raw_line or not raw_line[0].isspace():
                continue
            dep = raw_line.strip().rsplit(" (", 1)[0].strip()
            if not dep:
                continue
            if cur_real != root_real and self_id is not None and not skipped_self_id and dep == self_id:
                skipped_self_id = True
                continue
            if _is_darwin_system_lib(dep):
                continue

            dep_path: Path | None = None
            lib_rel: str
            allow_subpaths = False
            if dep.startswith("@executable_path/"):
                rel_after = dep[len("@executable_path/") :]
                if not rel_after or rel_after.startswith("/") or "//" in rel_after or "\\" in rel_after or "\x00" in rel_after:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} has invalid @executable_path dependency {dep!r}",
                    )
                norm_rel = posixpath.normpath(rel_after)
                if norm_rel.startswith("../lib/") and len(norm_rel) > len("../lib/"):
                    lib_rel = _validate_closure_lib_rel(norm_rel[len("../lib/") :], allow_subpaths=True)
                    allow_subpaths = True
                elif (strict_rpath or root_cs_runtime) and (norm_rel.startswith(("..", "/")) or norm_rel == "."):
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} has escaping @executable_path dependency {dep!r}",
                    )
                elif root_cs_runtime:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} has non-closure @executable_path dependency {dep!r} under CS_RUNTIME",
                    )
                else:
                    lib_rel = _validate_closure_lib_rel(os.path.basename(norm_rel), allow_subpaths=False)
                dep_path = Path(os.path.normpath(str(root_dir / norm_rel)))
            elif dep.startswith("@loader_path/"):
                rel_after = dep[len("@loader_path/") :]
                if not rel_after or rel_after.startswith("/") or "//" in rel_after or "\\" in rel_after or "\x00" in rel_after:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} has invalid @loader_path dependency {dep!r}",
                    )
                if cur_real != root_real:
                    joined = (
                        posixpath.normpath(posixpath.join(cur_subdir, rel_after))
                        if cur_subdir
                        else posixpath.normpath(rel_after)
                    )
                    if joined.startswith(("/", "..")) or joined in {"", "."}:
                        if strict_rpath or root_cs_runtime:
                            raise ModelEngineError(
                                "local_model_executable_untrusted",
                                f"Mach-O {cur} has escaping @loader_path dependency {dep!r}",
                            )
                        lib_rel = os.path.basename(dep)
                    else:
                        lib_rel = _validate_closure_lib_rel(joined, allow_subpaths=True)
                        allow_subpaths = True
                    dep_path = Path(os.path.normpath(str(cur_real.parent / rel_after)))
                else:
                    norm_rel = posixpath.normpath(rel_after)
                    if norm_rel.startswith("../lib/") and len(norm_rel) > len("../lib/"):
                        lib_rel = _validate_closure_lib_rel(norm_rel[len("../lib/") :], allow_subpaths=True)
                        allow_subpaths = True
                    elif (strict_rpath or root_cs_runtime) and (norm_rel.startswith(("..", "/")) or norm_rel == "."):
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"Mach-O {cur} has escaping @loader_path dependency {dep!r}",
                        )
                    elif root_cs_runtime:
                        raise ModelEngineError(
                            "local_model_executable_untrusted",
                            f"Mach-O {cur} has non-closure @loader_path dependency {dep!r} under CS_RUNTIME",
                        )
                    else:
                        lib_rel = _validate_closure_lib_rel(os.path.basename(norm_rel), allow_subpaths=False)
                    dep_path = Path(os.path.normpath(str(cur_real.parent / norm_rel)))
            elif dep.startswith("@rpath/"):
                raw_rpath_rel = dep[len("@rpath/") :]
                lib_rel = _validate_closure_lib_rel(raw_rpath_rel, allow_subpaths=True)
                allow_subpaths = True
                for rp in search_rpaths:
                    cand = Path(rp).joinpath(*lib_rel.split("/"))
                    if os.path.lexists(cand):
                        dep_path = cand
                        break
                if dep_path is None:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"unresolved @rpath dependency {dep!r} for {cur}",
                    )
            elif dep.startswith("/"):
                if root_cs_runtime:
                    raise ModelEngineError(
                        "local_model_executable_untrusted",
                        f"Mach-O {cur} has non-system absolute LC_LOAD_DYLIB {dep!r} under CS_RUNTIME hardened runtime",
                    )
                dep_path = Path(os.path.normpath(dep))
                lib_rel = os.path.basename(dep)
            else:
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"unsupported relative dylib path {dep!r} for {cur}",
                )

            if not os.path.lexists(dep_path):
                raise ModelEngineError(
                    "local_model_executable_untrusted",
                    f"missing dylib dependency {dep!r} -> {dep_path}",
                )
            cust = _verify_dependency_custody(
                dep_path,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
            )
            if cust.resolved_path == cur_real:
                continue
            _record_discovered_lib(
                discovered,
                discovered_custodies,
                lib_rel,
                dep_path,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
                allow_subpaths=allow_subpaths,
                verified_custody=cust,
            )
            if cust.resolved_path not in visited:
                child_subdir = posixpath.dirname(lib_rel) if "/" in lib_rel else ""
                queue.append((cust.resolved_path, child_subdir))

    return dict(sorted(discovered.items())), dict(sorted(discovered_custodies.items()))


def _parse_pe_import_dlls(exe_path: Path) -> list[str]:
    """Best-effort pure-Python PE32/PE32+ import table DLL name extractor."""
    try:
        data = exe_path.read_bytes()
    except OSError:
        return []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return []
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 2:
        return []
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        dd_off = opt_off + 96
    elif magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
    else:
        return []
    # IMAGE_DIRECTORY_ENTRY_IMPORT is index 1 (8 bytes each).
    if dd_off + 16 > opt_off + opt_size:
        return []
    import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)
    if import_rva == 0 or import_size == 0:
        return []

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr, raw_size))

    def _rva_to_off(rva: int) -> int | None:
        for vaddr, span, raw_ptr, raw_size in sections:
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta < raw_size:
                    return raw_ptr + delta
        return None

    desc_off = _rva_to_off(import_rva)
    if desc_off is None:
        return []
    dlls: list[str] = []
    while desc_off + 20 <= len(data):
        orig_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc_off)
        desc_off += 20
        if orig_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_off(name_rva)
        if name_off is None:
            continue
        end = data.find(b"\x00", name_off, min(len(data), name_off + 260))
        if end > name_off:
            name = data[name_off:end].decode("ascii", errors="ignore").strip()
            if name and name not in dlls:
                dlls.append(name)
    return dlls


def _discover_windows_dlls(
    root_exe: Path,
    *,
    allow_owner_custody: bool,
    allowed_uids: set[int] | None,
) -> tuple[dict[str, Path], dict[str, ExecutableCustody]]:
    discovered: dict[str, Path] = {}
    discovered_custodies: dict[str, ExecutableCustody] = {}
    parent = root_exe.parent
    exe_lower = root_exe.name.lower()
    try:
        entries = sorted(parent.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        raise ModelEngineError(
            "local_model_executable_untrusted",
            f"cannot scan executable directory {parent} for DLL dependencies: {exc}",
        ) from exc
    for entry in entries:
        if entry.name.lower().endswith(".dll") and entry.name.lower() != exe_lower:
            _record_discovered_lib(
                discovered,
                discovered_custodies,
                entry.name,
                entry,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
            )
    # Also inspect PE import table to capture any sibling DLL referenced with mixed case.
    known_lower = {k.lower() for k in discovered}
    for imported in _parse_pe_import_dlls(root_exe):
        if imported.lower() in known_lower or imported.lower() == exe_lower:
            continue
        cand = parent / imported
        if os.path.lexists(cand):
            _record_discovered_lib(
                discovered,
                discovered_custodies,
                cand.name,
                cand,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
            )
            known_lower.add(cand.name.lower())
    return dict(sorted(discovered.items())), dict(sorted(discovered_custodies.items()))


def _discover_shared_library_dependencies_with_custody(
    executable: Path,
    *,
    platform_name: str | None = None,
    run_cmd: DepCmdRunner | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    strict_rpath: bool = True,
    root_verified: bool = False,
) -> tuple[dict[str, Path], dict[str, ExecutableCustody]]:
    if not root_verified:
        root_cust = verify_executable_custody(
            executable,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
            require_executable=False,
        )
        executable = root_cust.resolved_path
    fmt = _inspect_executable_format(executable)
    if fmt in {"script", "unknown"}:
        return {}, {}
    plat = platform_name if platform_name is not None else sys.platform
    runner = _default_dep_cmd_runner if run_cmd is None else run_cmd
    which = shutil.which if which_fn is None else which_fn
    injected = run_cmd is not None

    if plat == "darwin":
        return _discover_darwin_dylibs(
            executable,
            runner,
            which,
            injected_runner=injected,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
            strict_rpath=strict_rpath,
        )
    if plat.startswith("linux"):
        return _discover_linux_shared_libs(
            executable,
            runner,
            which,
            injected_runner=injected,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
            strict_rpath=strict_rpath,
        )
    if plat == "win32":
        return _discover_windows_dlls(
            executable,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
        )
    return {}, {}


def discover_shared_library_dependencies(
    executable: Path,
    *,
    platform_name: str | None = None,
    run_cmd: DepCmdRunner | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    strict_rpath: bool = True,
) -> dict[str, Path]:
    """Automatically discover and custody-verify all transitive non-system shared-library dependencies."""
    discovered, _ = _discover_shared_library_dependencies_with_custody(
        executable,
        platform_name=platform_name,
        run_cmd=run_cmd,
        which_fn=which_fn,
        allow_owner_custody=allow_owner_custody,
        allowed_uids=allowed_uids,
        strict_rpath=strict_rpath,
        root_verified=False,
    )
    return discovered


def _hash_closure_manifest(entries: Sequence[tuple[str, int, str]]) -> str:
    ordered = sorted(entries, key=lambda item: item[0].encode("utf-8"))
    hasher = hashlib.sha256()
    hasher.update(f"{CLOSURE_MANIFEST_SCHEME}\n".encode("utf-8"))
    for rel, size, sha in ordered:
        hasher.update(f"{sha} {size} {rel}\n".encode("utf-8"))
    return hasher.hexdigest()


def compute_executable_closure_sha256(
    executable: Path | str,
    *,
    extra_files: Mapping[str, Path] | None = None,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    discover_shared_libs: bool = True,
    require_native: bool = False,
    platform_name: str | None = None,
    run_cmd: DepCmdRunner | None = None,
) -> tuple[ExecutableCustody, str, dict[str, ExecutableCustody]]:
    """Verify custody of ``executable``, discovered shared libraries, and extra files, computing ``closure_sha256``."""
    primary = verify_executable_custody(
        executable,
        allow_owner_custody=allow_owner_custody,
        allowed_uids=allowed_uids,
        require_executable=True,
    )
    if require_native:
        _require_native_executable(primary.resolved_path)

    bin_name = primary.resolved_path.name
    if not identifiers.is_portable_component(bin_name):
        raise ModelEngineError("local_model_executable_untrusted", f"non-portable binary name: {bin_name!r}")
    bin_rel = f"bin/{bin_name}"
    plat = platform_name if platform_name is not None else sys.platform

    member_custodies: dict[str, ExecutableCustody] = {}
    entries: list[tuple[str, int, str]] = [(bin_rel, primary.size, primary.sha256)]
    seen_rels: set[str] = {bin_rel}
    seen_rels_lower: set[str] = {bin_rel.lower()}

    if discover_shared_libs:
        discovered, discovered_custodies = _discover_shared_library_dependencies_with_custody(
            primary.resolved_path,
            platform_name=plat,
            run_cmd=run_cmd,
            allow_owner_custody=allow_owner_custody,
            allowed_uids=allowed_uids,
            strict_rpath=True,
            root_verified=True,
        )
        # On win32, materialize DLLs directly alongside the .exe inside bin/ for AppDir #2 precedence.
        lib_prefix = "bin" if plat == "win32" else "lib"
        for lib_rel in sorted(discovered.keys()):
            try:
                rel = validate_rel_posix_path(f"{lib_prefix}/{lib_rel}", code="model_manifest_invalid")
            except ModelFetcherError as exc:
                raise ModelEngineError("local_model_executable_untrusted", exc.detail or str(exc)) from exc
            if rel in seen_rels or (plat == "win32" and rel.lower() in seen_rels_lower):
                raise ModelEngineError("local_model_executable_untrusted", f"duplicate closure member: {rel!r}")
            seen_rels.add(rel)
            seen_rels_lower.add(rel.lower())
            lcust = discovered_custodies[lib_rel]
            member_custodies[rel] = lcust
            entries.append((rel, lcust.size, lcust.sha256))

    if extra_files:
        for raw_rel, fpath in extra_files.items():
            try:
                rel = validate_rel_posix_path(raw_rel, code="model_manifest_invalid")
            except ModelFetcherError as exc:
                raise ModelEngineError("local_model_config_invalid", exc.detail or str(exc)) from exc
            if rel in seen_rels:
                raise ModelEngineError("local_model_config_invalid", f"duplicate closure member: {rel!r}")
            seen_rels.add(rel)
            fcustody = verify_executable_custody(
                fpath,
                allow_owner_custody=allow_owner_custody,
                allowed_uids=allowed_uids,
                require_executable=False,
            )
            member_custodies[rel] = fcustody
            entries.append((rel, fcustody.size, fcustody.sha256))

    return primary, _hash_closure_manifest(entries), member_custodies


def closures_dir_for_home(csk_home: Path) -> Path:
    return Path(csk_home) / "models" / "closures"


def _copy_verified_to_closure(
    src_path: Path,
    dest_path: Path,
    expected_sha256: str,
    *,
    mode: int,
    root_dir: Path | None = None,
) -> None:
    """Copy ``src_path`` (``O_NOFOLLOW``) into ``dest_path`` atomically with ``st_nlink == 1``, verifying SHA-256."""
    if root_dir is not None:
        cur = root_dir
        for part in dest_path.parent.relative_to(root_dir).parts:
            cur = cur / part
            _ensure_private_0700_dir(cur, create=True)
    else:
        _ensure_private_0700_dir(dest_path.parent, create=True)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    in_fd = os.open(src_path, flags)
    tmp_path: Path | None = None
    try:
        in_st = os.fstat(in_fd)
        if not stat.S_ISREG(in_st.st_mode):
            raise ModelEngineError("local_model_executable_untrusted", f"non-regular closure source: {src_path}")
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_path.name}.", suffix=".tmp", dir=dest_path.parent)
        tmp_path = Path(tmp_name)
        hasher = hashlib.sha256()
        try:
            if sys.platform != "win32" and os.name == "posix":
                os.fchmod(tmp_fd, mode)
            with os.fdopen(tmp_fd, "wb") as out_handle:
                tmp_fd = -1
                while True:
                    chunk = os.read(in_fd, _CHUNK_BYTES)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    out_handle.write(chunk)
                out_handle.flush()
                os.fsync(out_handle.fileno())
        finally:
            if tmp_fd >= 0:
                os.close(tmp_fd)

        actual_sha = hasher.hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise ModelEngineError(
                "local_model_closure_mismatch",
                f"executable changed during closure copy: expected {expected_sha256}, got {actual_sha}",
            )
        os.replace(tmp_path, dest_path)
        tmp_path = None
        transactions._sync_directory(dest_path.parent)
    finally:
        os.close(in_fd)
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _verify_existing_closure_dir(
    closure_dir: Path,
    *,
    bin_name: str,
    expected_closure_sha256: str,
    expected_members: Mapping[str, str] | None = None,
    require_native: bool = True,
) -> tuple[str, Path | None, tuple[str, ...]]:
    """Strictly verify EVERY file and subdirectory inside ``closure_dir`` (creation and reuse).

    Returns ``(bin_sha256, lib_dir_or_none, sorted_discovered_lib_names)``.
    Raises ``local_model_closure_mismatch`` on any missing, extra, symlinked,
    hardlinked, permission-widened, or content-tampered closure member.
    """
    try:
        _ensure_private_0700_dir(closure_dir, create=False)
    except ModelEngineError as exc:
        raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc

    if sys.platform != "win32" and os.name == "posix":
        owner_uids = {os.geteuid()}
        owner_gids = {os.getegid()}
    else:
        owner_uids = {0}
        owner_gids = {0}
    bin_rel = f"bin/{bin_name}"

    observed_entries: list[tuple[str, int, str]] = []
    observed_shas: dict[str, str] = {}
    lib_names: list[str] = []
    bin_dll_names: list[str] = []

    def _walk(cur_dir: Path, rel_prefix: str) -> None:
        try:
            items = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError as exc:
            raise ModelEngineError("local_model_closure_mismatch", f"cannot scan closure dir {cur_dir}: {exc}") from exc
        for entry in items:
            if entry.is_symlink():
                raise ModelEngineError(
                    "local_model_closure_mismatch",
                    f"symlink refused inside closure directory: {entry.path}",
                )
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            epath = Path(entry.path)
            try:
                st = epath.lstat()
            except OSError as exc:
                raise ModelEngineError("local_model_closure_mismatch", f"cannot stat closure entry {epath}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0)):
                raise ModelEngineError("local_model_closure_mismatch", f"symlink refused inside closure: {epath}")
            if stat.S_ISDIR(st.st_mode):
                try:
                    _ensure_private_0700_dir(epath, create=False)
                except ModelEngineError as exc:
                    raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc
                _walk(epath, rel)
            elif stat.S_ISREG(st.st_mode):
                if os.name == "posix" and (st.st_mode & 0o077):
                    raise ModelEngineError(
                        "local_model_closure_mismatch",
                        f"closure file has unsafe permissions ({oct(stat.S_IMODE(st.st_mode))}): {epath}",
                    )
                fsha, fsize = _hash_regular_file_nofollow(
                    epath,
                    require_executable=(rel == bin_rel),
                    allowed_uids=owner_uids,
                    trusted_gids=owner_gids,
                    require_single_link=True,
                    error_code="local_model_closure_mismatch",
                )
                observed_shas[rel] = fsha
                observed_entries.append((rel, fsize, fsha))
                if rel.startswith("lib/") and len(rel) > 4:
                    lib_names.append(rel[4:])
                elif rel.startswith("bin/") and rel != bin_rel and rel.lower().endswith(".dll"):
                    if require_native and _inspect_executable_format(epath) != "pe":
                        raise ModelEngineError(
                            "local_model_closure_mismatch",
                            f"closure DLL {rel!r} is not a valid PE binary: {epath}",
                        )
                    bin_dll_names.append(rel[4:])
            else:
                raise ModelEngineError("local_model_closure_mismatch", f"non-regular entry in closure: {epath}")

    _walk(closure_dir, "")

    if bin_rel not in observed_shas:
        raise ModelEngineError(
            "local_model_closure_mismatch",
            f"closure missing launch binary {bin_rel!r}: {closure_dir}",
        )
    launch_bin = closure_dir / "bin" / bin_name
    if require_native:
        _require_native_executable(launch_bin)

    if expected_members is not None:
        if set(observed_shas.keys()) != set(expected_members.keys()):
            raise ModelEngineError(
                "local_model_closure_mismatch",
                f"closure member set mismatch in {closure_dir}",
            )
        for rel, want_sha in expected_members.items():
            if not hmac.compare_digest(observed_shas[rel], want_sha):
                raise ModelEngineError(
                    "local_model_closure_mismatch",
                    f"closure member {rel!r} tampered in {closure_dir}",
                )

    recomputed = _hash_closure_manifest(observed_entries)
    if not hmac.compare_digest(recomputed, expected_closure_sha256):
        raise ModelEngineError(
            "local_model_closure_mismatch",
            f"closure verification failed: expected {expected_closure_sha256}, computed {recomputed}",
        )

    lib_dir = closure_dir / "lib" if lib_names else None
    return observed_shas[bin_rel], lib_dir, tuple(sorted([*lib_names, *bin_dll_names]))


def _verify_closure_root_custody(
    csk_home: Path,
    *,
    allow_missing: bool,
) -> tuple[Path, Path] | None:
    """Verify custody of ``csk_home``, ``models/``, and ``models/closures/`` via ``lstat`` without blind ``resolve()``."""
    if sys.platform != "win32" and os.name == "posix":
        eff_uids = {0, os.geteuid()}
        trusted_gids = set(_TRUSTED_ADMIN_GIDS) | {os.getegid()}
    else:
        eff_uids = {0}
        trusted_gids = set(_TRUSTED_ADMIN_GIDS)

    if not os.path.lexists(csk_home):
        if allow_missing:
            return None
        csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(csk_home, 0o700)

    try:
        verified_home = _check_ancestors_custody(
            csk_home,
            allowed_uids=eff_uids,
            trusted_gids=trusted_gids,
            context="closure home",
        )
    except ModelEngineError as exc:
        raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc

    models_dir = verified_home / "models"
    if not os.path.lexists(models_dir):
        if allow_missing:
            return None
        try:
            _ensure_private_0700_dir(models_dir, create=True)
        except ModelEngineError as exc:
            raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc
    else:
        try:
            _ensure_private_0700_dir(models_dir, create=False)
        except ModelEngineError as exc:
            raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc

    closures_dir = models_dir / "closures"
    if not os.path.lexists(closures_dir):
        if allow_missing:
            return None
        try:
            _ensure_private_0700_dir(closures_dir, create=True)
        except ModelEngineError as exc:
            raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc
    else:
        try:
            _ensure_private_0700_dir(closures_dir, create=False)
        except ModelEngineError as exc:
            raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc

    return verified_home, closures_dir


def _match_materialized_closure_binary(
    executable: Path,
    verified_closures: Path,
    raw_base_closures: Path,
) -> tuple[Path, str, str] | None:
    """If ``executable`` points at ``<verified_closures>/<64hex>/bin/<name>``, return ``(closure_dir, sha, name)``."""
    exe_abs = executable if executable.is_absolute() else executable.absolute()
    rel: Path | None = None
    for candidate_base in (verified_closures, raw_base_closures.absolute()):
        try:
            rel = exe_abs.relative_to(candidate_base)
            break
        except ValueError:
            continue
    if rel is None:
        return None
    parts = rel.parts
    if len(parts) == 3 and _HEX64_RE.fullmatch(parts[0]) and parts[1] == "bin" and identifiers.is_portable_component(parts[2]):
        return verified_closures / parts[0], parts[0].lower(), parts[2]
    return None


def prepare_executable_closure(
    executable: Path | str,
    *,
    csk_home: Path,
    posture: str = "standard",
    extra_files: Mapping[str, Path] | None = None,
    expected_closure_sha256: str | None = None,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    create_dirs: bool = True,
    platform_name: str | None = None,
    run_cmd: DepCmdRunner | None = None,
    require_expected_sha256: bool = False,
) -> ExecutableClosure:
    """Verify executable custody and (in ``hardened`` posture) materialize/re-verify a binary+dylib closure."""
    expected_norm: str | None = None
    if expected_closure_sha256 is not None:
        try:
            expected_norm = normalize_sha256(expected_closure_sha256, code="local_model_closure_mismatch")
        except ModelFetcherError as exc:
            raise ModelEngineError("local_model_closure_mismatch", exc.detail or str(exc)) from exc
    elif require_expected_sha256:
        raise ModelEngineError(
            "local_model_closure_mismatch",
            "hardened posture requires an explicit expected_closure_sha256",
        )

    csk_home_path = Path(csk_home)
    base_closures = closures_dir_for_home(csk_home_path)
    declared_path = Path(executable).expanduser()
    if not declared_path.is_absolute():
        declared_path = declared_path.absolute()

    # Reuse fast-path when hardened posture launches an already-materialized manager closure binary
    # (only when owner custody is permitted; admin-pinned hardened launches must verify root/admin source).
    if posture == "hardened" and allow_owner_custody and allowed_uids is None and extra_files is None:
        verified_roots = _verify_closure_root_custody(csk_home_path, allow_missing=True)
        if verified_roots is not None:
            _verified_home, verified_closures = verified_roots
            matched = _match_materialized_closure_binary(declared_path, verified_closures, base_closures)
            if matched is not None:
                closure_dir, dir_sha, bin_name = matched
                if expected_norm is not None and not hmac.compare_digest(dir_sha, expected_norm):
                    raise ModelEngineError(
                        "local_model_closure_mismatch",
                        f"executable closure digest mismatch: expected {expected_norm}, got {dir_sha}",
                    )
                bin_sha, lib_dir, lib_names = _verify_existing_closure_dir(
                    closure_dir,
                    bin_name=bin_name,
                    expected_closure_sha256=dir_sha,
                    require_native=True,
                )
                return ExecutableClosure(
                    launch_executable=closure_dir / "bin" / bin_name,
                    original_executable=declared_path,
                    executable_sha256=bin_sha,
                    closure_sha256=dir_sha,
                    closure_dir=closure_dir,
                    copied_into_closure=True,
                    lib_dir=lib_dir,
                    discovered_libs=lib_names,
                )

    primary, closure_sha, member_custodies = compute_executable_closure_sha256(
        executable,
        extra_files=extra_files,
        allow_owner_custody=allow_owner_custody,
        allowed_uids=allowed_uids,
        discover_shared_libs=(posture == "hardened"),
        require_native=(posture == "hardened"),
        platform_name=platform_name,
        run_cmd=run_cmd,
    )
    if expected_norm is not None and not hmac.compare_digest(closure_sha, expected_norm):
        raise ModelEngineError(
            "local_model_closure_mismatch",
            f"executable closure digest mismatch: expected {expected_norm}, got {closure_sha}",
        )

    bin_name = primary.resolved_path.name
    if not identifiers.is_portable_component(bin_name):
        raise ModelEngineError("local_model_executable_untrusted", f"non-portable binary name: {bin_name!r}")
    bin_rel = f"bin/{bin_name}"
    lib_rels = [rel[4:] for rel in member_custodies if rel.startswith("lib/") and len(rel) > 4]
    bin_dll_rels = [
        rel[4:]
        for rel in member_custodies
        if rel.startswith("bin/") and rel != bin_rel and rel.lower().endswith(".dll")
    ]
    discovered_lib_names = tuple(sorted([*lib_rels, *bin_dll_rels]))

    if posture != "hardened":
        return ExecutableClosure(
            launch_executable=primary.resolved_path,
            original_executable=primary.declared_path,
            executable_sha256=primary.sha256,
            closure_sha256=closure_sha,
            closure_dir=None,
            copied_into_closure=False,
            lib_dir=None,
            discovered_libs=discovered_lib_names,
        )

    if not create_dirs:
        closure_dir = base_closures / closure_sha
        launch_bin = closure_dir / "bin" / bin_name
        lib_dir = closure_dir / "lib" if lib_rels else None
        return ExecutableClosure(
            launch_executable=launch_bin,
            original_executable=primary.declared_path,
            executable_sha256=primary.sha256,
            closure_sha256=closure_sha,
            closure_dir=closure_dir,
            copied_into_closure=False,
            lib_dir=lib_dir,
            discovered_libs=discovered_lib_names,
        )

    verified_roots = _verify_closure_root_custody(csk_home_path, allow_missing=False)
    assert verified_roots is not None
    _verified_home, verified_closures = verified_roots
    closure_dir = verified_closures / closure_sha
    launch_bin = closure_dir / "bin" / bin_name
    lib_dir = closure_dir / "lib" if lib_rels else None

    expected_members: dict[str, str] = {bin_rel: primary.sha256}
    for rel, fcust in member_custodies.items():
        expected_members[rel] = fcust.sha256

    if os.path.lexists(closure_dir):
        # Reuse path: EVERY member in the existing closure must verify intact (never mask tampering!).
        _verify_existing_closure_dir(
            closure_dir,
            bin_name=bin_name,
            expected_closure_sha256=closure_sha,
            expected_members=expected_members,
            require_native=True,
        )
    else:
        staged_dir = Path(tempfile.mkdtemp(prefix=f".{closure_sha[:12]}-", dir=verified_closures))
        tmp_dir: Path | None = staged_dir
        if os.name == "posix":
            os.chmod(staged_dir, 0o700)
        try:
            _copy_verified_to_closure(
                primary.resolved_path,
                staged_dir / "bin" / bin_name,
                primary.sha256,
                mode=0o700,
                root_dir=staged_dir,
            )
            for rel, fcust in sorted(member_custodies.items()):
                dest = staged_dir.joinpath(*rel.split("/"))
                mode = (
                    0o700
                    if (rel.startswith("lib/") or (rel.startswith("bin/") and rel.lower().endswith(".dll")))
                    else 0o600
                )
                _copy_verified_to_closure(
                    fcust.resolved_path,
                    dest,
                    fcust.sha256,
                    mode=mode,
                    root_dir=staged_dir,
                )
            _verify_existing_closure_dir(
                staged_dir,
                bin_name=bin_name,
                expected_closure_sha256=closure_sha,
                expected_members=expected_members,
                require_native=True,
            )
            try:
                os.replace(staged_dir, closure_dir)
                tmp_dir = None
            except OSError:
                # Concurrent creator raced to publish closure_dir; verify the published directory strictly.
                if not os.path.lexists(closure_dir):
                    raise
                shutil.rmtree(staged_dir, ignore_errors=True)
                tmp_dir = None
            transactions._sync_directory(verified_closures)
            _verify_existing_closure_dir(
                closure_dir,
                bin_name=bin_name,
                expected_closure_sha256=closure_sha,
                expected_members=expected_members,
                require_native=True,
            )
        finally:
            if tmp_dir is not None and os.path.lexists(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)

    return ExecutableClosure(
        launch_executable=launch_bin,
        original_executable=primary.declared_path,
        executable_sha256=primary.sha256,
        closure_sha256=closure_sha,
        closure_dir=closure_dir,
        copied_into_closure=True,
        lib_dir=lib_dir,
        discovered_libs=discovered_lib_names,
    )


# ---------------------------------------------------------------------------
# Closed Inference Engine Command Compiler
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CompiledEngineCommand:
    """Fully compiled, zero-shell launch specification for a managed local inference engine."""

    engine: EngineName
    argv: tuple[str, ...]
    env: dict[str, str]
    executable_path: Path
    executable_sha256: str
    executable_closure_sha256: str
    closure_dir: Path | None
    endpoint_kind: EndpointKind
    uds_path: Path | None
    bind_host: str | None
    bind_port: int | None
    api_key_file: Path | None
    served_model_id: str
    weights_path: Path
    preset: LaunchPresetParams
    dialects: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "argv": list(self.argv),
            "executable_path": str(self.executable_path),
            "executable_sha256": self.executable_sha256,
            "executable_closure_sha256": self.executable_closure_sha256,
            "closure_dir": str(self.closure_dir) if self.closure_dir is not None else None,
            "endpoint_kind": self.endpoint_kind,
            "uds_path": str(self.uds_path) if self.uds_path is not None else None,
            "bind_host": self.bind_host,
            "bind_port": self.bind_port,
            "api_key_file": str(self.api_key_file) if self.api_key_file is not None else None,
            "served_model_id": self.served_model_id,
            "weights_path": str(self.weights_path),
            "preset": self.preset.to_dict(),
            "dialects": list(self.dialects),
        }


def _validate_served_model_id(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 256 or _has_control_chars(raw):
        raise ModelEngineError("local_model_config_invalid", f"invalid served_model_id: {raw!r}")
    if raw.startswith("-"):
        raise ModelEngineError("local_model_config_invalid", f"served_model_id must not start with '-': {raw!r}")
    return raw.strip()


def _validate_api_key_file(api_key_file: Path | None, *, csk_home: Path, instance_id: str) -> Path:
    if api_key_file is None:
        short_hex = hashlib.sha256(instance_id.encode("utf-8")).hexdigest()[:12]
        return Path(csk_home) / "models" / "keys" / f"{short_hex}.key"
    key_path = Path(api_key_file)
    if os.path.lexists(key_path):
        try:
            st = key_path.lstat()
        except OSError as exc:
            raise ModelEngineError("local_model_config_invalid", f"cannot inspect api_key_file {key_path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ModelEngineError("local_model_config_invalid", f"api_key_file must be a regular non-symlink file: {key_path}")
        if sys.platform != "win32" and os.name == "posix":
            if st.st_uid != os.geteuid():
                raise ModelEngineError("local_model_config_invalid", f"api_key_file owner mismatch: {key_path}")
            if st.st_mode & 0o077:
                raise ModelEngineError(
                    "local_model_config_invalid",
                    f"api_key_file must be 0600 (got {oct(stat.S_IMODE(st.st_mode))}): {key_path}",
                )
    return key_path


def _compile_llama_preset_flags(preset: LaunchPresetParams) -> list[str]:
    flags: list[str] = []
    if preset.ctx_size is not None:
        flags.extend(["--ctx-size", str(preset.ctx_size)])
    if preset.gpu_layers is not None:
        if preset.gpu_layers == "all":
            flags.extend(["--n-gpu-layers", "999"])
        else:
            flags.extend(["--n-gpu-layers", str(preset.gpu_layers)])
    if preset.threads is not None:
        flags.extend(["--threads", str(preset.threads)])
    if preset.threads_batch is not None:
        flags.extend(["--threads-batch", str(preset.threads_batch)])
    if preset.batch_size is not None:
        flags.extend(["--batch-size", str(preset.batch_size)])
    if preset.ubatch_size is not None:
        flags.extend(["--ubatch-size", str(preset.ubatch_size)])
    if preset.parallel is not None:
        flags.extend(["--parallel", str(preset.parallel)])
    if preset.temperature_milli is not None:
        flags.extend(["--temp", _format_milli(preset.temperature_milli)])
    if preset.top_p_milli is not None:
        flags.extend(["--top-p", _format_milli(preset.top_p_milli)])
    if preset.top_k is not None:
        flags.extend(["--top-k", str(preset.top_k)])
    if preset.min_p_milli is not None:
        flags.extend(["--min-p", _format_milli(preset.min_p_milli)])
    if preset.repeat_penalty_milli is not None:
        flags.extend(["--repeat-penalty", _format_milli(preset.repeat_penalty_milli)])
    if preset.flash_attn is not None:
        flags.extend(["--flash-attn", preset.flash_attn])
    if preset.cache_type_k is not None:
        flags.extend(["--cache-type-k", preset.cache_type_k])
    if preset.cache_type_v is not None:
        flags.extend(["--cache-type-v", preset.cache_type_v])
    if preset.jinja is True:
        flags.append("--jinja")
    elif preset.jinja is False:
        flags.append("--no-jinja")
    if preset.seed is not None:
        flags.extend(["--seed", str(preset.seed)])
    if preset.mlock is True:
        flags.append("--mlock")
    if preset.no_mmap is True:
        flags.append("--no-mmap")
    if preset.max_tokens is not None:
        flags.extend(["--n-predict", str(preset.max_tokens)])
    if preset.reasoning_budget is not None:
        flags.extend(["--reasoning-budget", str(preset.reasoning_budget)])
    if preset.reasoning_format is not None:
        flags.extend(["--reasoning-format", preset.reasoning_format])
    return flags


HARDENED_REFUSED_TCP_ENGINES: frozenset[str] = frozenset({"mlx-lm", "vllm", "ollama"})


def _read_verified_api_key_file(key_path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(key_path, flags)
    except OSError as exc:
        raise ModelEngineError("local_model_config_invalid", f"cannot read api_key_file {key_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelEngineError("local_model_config_invalid", f"api_key_file must be a regular file: {key_path}")
        if sys.platform != "win32" and os.name == "posix":
            if st.st_uid != os.geteuid():
                raise ModelEngineError("local_model_config_invalid", f"api_key_file owner mismatch: {key_path}")
            if st.st_mode & 0o077:
                raise ModelEngineError("local_model_config_invalid", f"api_key_file must be 0600: {key_path}")
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    key = raw.decode("utf-8").strip()
    if not key or _has_control_chars(key):
        raise ModelEngineError("local_model_config_invalid", f"api_key_file is empty or invalid: {key_path}")
    return key


def compile_engine_command(
    *,
    engine: str,
    executable: Path | str,
    weights_path: Path | str,
    served_model_id: str,
    csk_home: Path,
    instance_id: str,
    preset: LaunchPresetParams | Mapping[str, Any] | str | None = None,
    operator_extra_args: Sequence[str] = (),
    api_key_file: Path | None = None,
    api_key: str | None = None,
    bind_port: int | None = None,
    posture: str = "standard",
    sensitive_egress: bool = False,
    expected_closure_sha256: str | None = None,
    closure_extra_files: Mapping[str, Path] | None = None,
    base_env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
    create_dirs: bool = True,
    uds_fallback_root: Path | None = None,
    allow_owner_custody: bool = True,
    allowed_uids: set[int] | None = None,
    dep_cmd_runner: DepCmdRunner | None = None,
) -> CompiledEngineCommand:
    """Compile a closed, hardened, zero-shell command for a local inference engine."""
    canonical_engine = normalize_engine_name(engine)
    served_id = _validate_served_model_id(served_model_id)
    plat = platform_name if platform_name is not None else sys.platform

    if (posture == "hardened" or sensitive_egress) and canonical_engine in HARDENED_REFUSED_TCP_ENGINES:
        raise ModelEngineError(
            "local_model_engine_unsupported",
            f"managed loopback TCP engine {canonical_engine!r} is refused in hardened posture or under sensitive_egress; "
            "use llama.cpp or strata",
        )

    raw_weights_str = str(weights_path)
    if not raw_weights_str or raw_weights_str.startswith("-") or _has_control_chars(raw_weights_str):
        raise ModelEngineError("local_model_config_invalid", f"unsafe weights path: {weights_path!r}")
    weights = Path(weights_path).expanduser()
    if not weights.is_absolute() or ".." in weights.parts:
        raise ModelEngineError(
            "local_model_config_invalid",
            f"weights_path must be an absolute normalized local filesystem path: {weights_path!r}",
        )

    parsed_preset = parse_launch_preset(preset, context=f"{canonical_engine}.launch_preset")
    validated_extra = validate_operator_extra_args(
        operator_extra_args,
        engine=canonical_engine,
        posture=posture,
        sensitive_egress=sensitive_egress,
    )

    closure = prepare_executable_closure(
        executable,
        csk_home=Path(csk_home),
        posture=posture,
        extra_files=closure_extra_files,
        expected_closure_sha256=expected_closure_sha256,
        allow_owner_custody=allow_owner_custody,
        allowed_uids=allowed_uids,
        create_dirs=create_dirs,
        platform_name=plat,
        run_cmd=dep_cmd_runner,
        require_expected_sha256=(posture == "hardened"),
    )

    dialects = supported_dialects_for_engine(canonical_engine)
    uds: Path | None = None
    bind_host: str | None = None
    port: int | None = None
    key_file: Path | None = None
    endpoint_kind: EndpointKind
    extra_env: dict[str, str] = {}

    if closure.lib_dir is not None:
        if plat.startswith("linux"):
            extra_env["LD_LIBRARY_PATH"] = str(closure.lib_dir)
        elif plat == "darwin":
            dyld_dirs = [str(closure.lib_dir)]
            for lib_rel in closure.discovered_libs:
                parent_rel = posixpath.dirname(lib_rel)
                if parent_rel:
                    cand_dir = str(closure.lib_dir.joinpath(*parent_rel.split("/")))
                    if cand_dir not in dyld_dirs:
                        dyld_dirs.append(cand_dir)
            extra_env["DYLD_LIBRARY_PATH"] = ":".join(dyld_dirs)

    if canonical_engine == "llama.cpp":
        key_file = _validate_api_key_file(api_key_file, csk_home=Path(csk_home), instance_id=instance_id)
        preset_flags = _compile_llama_preset_flags(parsed_preset)
        core_flags: list[str]
        if plat == "win32":
            endpoint_kind = "tcp"
            bind_host = "127.0.0.1"
            port = bind_port if bind_port is not None else _pick_ephemeral_loopback_port()
            core_flags = [
                "--model",
                str(weights),
                "--host",
                bind_host,
                "--port",
                str(port),
                "--api-key-file",
                str(key_file),
                "--offline",
                "--no-webui",
                "--no-slots",
                "--alias",
                served_id,
            ]
        else:
            endpoint_kind = "uds"
            uds = short_uds_path(
                Path(csk_home),
                instance_id,
                create_dir=create_dirs,
                fallback_root=uds_fallback_root,
            )
            core_flags = [
                "--model",
                str(weights),
                "--host",
                str(uds),
                "--api-key-file",
                str(key_file),
                "--offline",
                "--no-webui",
                "--no-slots",
                "--alias",
                served_id,
            ]
        # Core flags ALWAYS appended LAST so neither preset nor operator_extra_args can override them!
        argv = (str(closure.launch_executable), *preset_flags, *validated_extra, *core_flags)

    elif canonical_engine == "strata":
        key_file = _validate_api_key_file(api_key_file, csk_home=Path(csk_home), instance_id=instance_id)
        preset_flags = []
        if parsed_preset.ctx_size is not None:
            preset_flags.extend(["--ctx-size", str(parsed_preset.ctx_size)])
        if parsed_preset.threads is not None:
            preset_flags.extend(["--threads", str(parsed_preset.threads)])
        if parsed_preset.gpu_layers is not None:
            preset_flags.extend(["--gpu-layers", str(parsed_preset.gpu_layers)])
        if parsed_preset.batch_size is not None:
            preset_flags.extend(["--batch-size", str(parsed_preset.batch_size)])
        if parsed_preset.parallel is not None:
            preset_flags.extend(["--parallel", str(parsed_preset.parallel)])
        if parsed_preset.temperature_milli is not None:
            preset_flags.extend(["--temp", _format_milli(parsed_preset.temperature_milli)])
        if parsed_preset.top_p_milli is not None:
            preset_flags.extend(["--top-p", _format_milli(parsed_preset.top_p_milli)])
        if parsed_preset.seed is not None:
            preset_flags.extend(["--seed", str(parsed_preset.seed)])

        if plat == "win32":
            endpoint_kind = "tcp"
            bind_host = "127.0.0.1"
            port = bind_port if bind_port is not None else _pick_ephemeral_loopback_port()
            core_flags = [
                "--model",
                str(weights),
                "--host",
                bind_host,
                "--port",
                str(port),
                "--api-key-file",
                str(key_file),
                "--offline",
                "--alias",
                served_id,
            ]
        else:
            endpoint_kind = "uds"
            uds = short_uds_path(
                Path(csk_home),
                instance_id,
                create_dir=create_dirs,
                fallback_root=uds_fallback_root,
            )
            core_flags = [
                "--model",
                str(weights),
                "--host",
                str(uds),
                "--api-key-file",
                str(key_file),
                "--offline",
                "--alias",
                served_id,
            ]
        argv = (str(closure.launch_executable), *preset_flags, *validated_extra, *core_flags)

    elif canonical_engine == "mlx-lm":
        endpoint_kind = "tcp"
        bind_host = "127.0.0.1"
        port = bind_port if bind_port is not None else _pick_ephemeral_loopback_port()
        extra_env["HF_HUB_OFFLINE"] = "1"
        extra_env["TRANSFORMERS_OFFLINE"] = "1"
        preset_flags = []
        if parsed_preset.temperature_milli is not None:
            preset_flags.extend(["--temp", _format_milli(parsed_preset.temperature_milli)])
        if parsed_preset.top_p_milli is not None:
            preset_flags.extend(["--top-p", _format_milli(parsed_preset.top_p_milli)])
        if parsed_preset.max_tokens is not None:
            preset_flags.extend(["--max-tokens", str(parsed_preset.max_tokens)])
        core_flags = [
            "--model",
            str(weights),
            "--host",
            bind_host,
            "--port",
            str(port),
        ]
        argv = (str(closure.launch_executable), *preset_flags, *validated_extra, *core_flags)

    elif canonical_engine == "vllm":
        endpoint_kind = "tcp"
        bind_host = "127.0.0.1"
        port = bind_port if bind_port is not None else _pick_ephemeral_loopback_port()
        vllm_key: str
        if api_key is not None:
            if not api_key or _has_control_chars(api_key):
                raise ModelEngineError("local_model_config_invalid", "invalid api_key for vllm")
            vllm_key = api_key
            if api_key_file is not None:
                key_file = _validate_api_key_file(api_key_file, csk_home=Path(csk_home), instance_id=instance_id)
        elif api_key_file is not None:
            key_file = _validate_api_key_file(api_key_file, csk_home=Path(csk_home), instance_id=instance_id)
            if os.path.lexists(key_file):
                vllm_key = _read_verified_api_key_file(key_file)
            else:
                vllm_key = secrets.token_hex(32)
        else:
            vllm_key = secrets.token_hex(32)
        extra_env["VLLM_API_KEY"] = vllm_key
        extra_env["HF_HUB_OFFLINE"] = "1"
        extra_env["TRANSFORMERS_OFFLINE"] = "1"
        extra_env["VLLM_NO_USAGE_STATS"] = "1"
        preset_flags = []
        if parsed_preset.ctx_size is not None:
            preset_flags.extend(["--max-model-len", str(parsed_preset.ctx_size)])
        if parsed_preset.parallel is not None:
            preset_flags.extend(["--max-num-seqs", str(parsed_preset.parallel)])
        if parsed_preset.seed is not None:
            preset_flags.extend(["--seed", str(parsed_preset.seed)])
        core_flags = [
            "--host",
            bind_host,
            "--port",
            str(port),
            "--served-model-name",
            served_id,
        ]
        argv = (str(closure.launch_executable), "serve", str(weights), *preset_flags, *validated_extra, *core_flags)

    else:  # ollama
        endpoint_kind = "tcp"
        bind_host = "127.0.0.1"
        port = bind_port if bind_port is not None else _pick_ephemeral_loopback_port()
        extra_env["OLLAMA_HOST"] = f"{bind_host}:{port}"
        extra_env["OLLAMA_ORIGINS"] = ""
        extra_env["OLLAMA_NOPRUNE"] = "1"
        if parsed_preset.parallel is not None:
            extra_env["OLLAMA_NUM_PARALLEL"] = str(parsed_preset.parallel)
        if parsed_preset.flash_attn == "on":
            extra_env["OLLAMA_FLASH_ATTENTION"] = "1"
        elif parsed_preset.flash_attn == "off":
            extra_env["OLLAMA_FLASH_ATTENTION"] = "0"
        argv = (str(closure.launch_executable), "serve")

    child_env = build_engine_env(base_env, engine=canonical_engine, extra_controlled_env=extra_env)

    return CompiledEngineCommand(
        engine=canonical_engine,
        argv=argv,
        env=child_env,
        executable_path=closure.launch_executable,
        executable_sha256=closure.executable_sha256,
        executable_closure_sha256=closure.closure_sha256,
        closure_dir=closure.closure_dir,
        endpoint_kind=endpoint_kind,
        uds_path=uds,
        bind_host=bind_host,
        bind_port=port,
        api_key_file=key_file,
        served_model_id=served_id,
        weights_path=weights,
        preset=parsed_preset,
        dialects=dialects,
    )


__all__ = [
    "ALLOWED_PRESET_KEYS",
    "CLOSURE_MANIFEST_SCHEME",
    "DEFAULT_LAUNCH_PRESETS",
    "ENGINE_DEFAULT_BINARIES",
    "ENGINE_DEFAULT_DIALECTS",
    "FORBIDDEN_LLAMA_FLAGS",
    "FORBIDDEN_LLAMA_FLAG_PREFIXES",
    "FORBIDDEN_PRESET_KEYS",
    "HARDENED_REFUSED_TCP_ENGINES",
    "MAX_UDS_PATH_BYTES",
    "SUPPORTED_ENGINES",
    "CompiledEngineCommand",
    "DepCmdRunner",
    "EndpointKind",
    "EngineName",
    "ExecutableClosure",
    "ExecutableCustody",
    "FlashAttnMode",
    "LaunchPresetParams",
    "ModelEngineError",
    "build_engine_env",
    "closures_dir_for_home",
    "compile_engine_command",
    "compute_executable_closure_sha256",
    "default_binary_for_engine",
    "discover_shared_library_dependencies",
    "normalize_engine_name",
    "parse_launch_preset",
    "prepare_executable_closure",
    "short_uds_path",
    "supported_dialects_for_engine",
    "validate_operator_extra_args",
    "verify_executable_custody",
    "verify_uds_socket_custody",
]
