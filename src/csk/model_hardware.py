"""100% local offline host hardware probe and model variant recommendations.

Design invariants:
- Performs ZERO network calls and sends ZERO telemetry.
- Uses only local OS interfaces:
  - Linux: ``/proc/meminfo`` + optional local ``nvidia-smi`` / ``rocm-smi``
    (strictly non-fatal if absent or failing).
  - macOS: ``sysctl`` (``hw.memsize``, CPU counts, Apple Silicon unified memory)
    + optional ``vm_stat``.
  - Windows: ``GlobalMemoryStatusEx`` via ``ctypes`` + optional local
    ``nvidia-smi``.
- Every hardware measurement and memory fit calculation is explicitly labeled
  as a local offline estimate (``is_estimate=True``,
  ``estimate_note="Local offline hardware estimate"``).
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import ctypes
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from typing import Any, Literal

from .catalog import CatalogModelEntry

ESTIMATE_NOTE = "Local offline hardware estimate"

GpuVendor = Literal["nvidia", "amd", "apple", "unknown"]
FitStatus = Literal["recommended", "tight", "too_large"]
OffloadStrategy = Literal["gpu_full", "unified_memory", "hybrid_cpu_gpu", "cpu_only"]

_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024

# Approximate bits-per-weight (including quantization block metadata) for offline estimates.
_QUANT_BITS_PER_WEIGHT: dict[str, float] = {
    "iq1_s": 1.6,
    "iq1_m": 1.8,
    "iq2_xxs": 2.1,
    "iq2_xs": 2.4,
    "q2_k": 2.65,
    "iq3_xxs": 3.1,
    "q3_k_s": 3.3,
    "q3_k_m": 3.5,
    "q3_k_l": 3.8,
    "iq4_xs": 4.25,
    "iq4_nl": 4.5,
    "q4_0": 4.55,
    "q4_1": 5.0,
    "q4_k_s": 4.6,
    "q4_k_m": 4.85,
    "q5_0": 5.5,
    "q5_1": 6.0,
    "q5_k_s": 5.55,
    "q5_k_m": 5.7,
    "q6_k": 6.6,
    "q8_0": 8.5,
    "fp8": 8.2,
    "f16": 16.0,
    "fp16": 16.0,
    "bf16": 16.0,
    "f32": 32.0,
    "fp32": 32.0,
}

# Quality tier ordering (higher = higher fidelity) used when ranking fitting variants.
_QUANT_QUALITY_RANK: dict[str, int] = {
    "iq1_s": 10,
    "iq1_m": 12,
    "iq2_xxs": 15,
    "iq2_xs": 18,
    "q2_k": 20,
    "iq3_xxs": 25,
    "q3_k_s": 28,
    "q3_k_m": 30,
    "q3_k_l": 33,
    "iq4_xs": 38,
    "iq4_nl": 40,
    "q4_0": 42,
    "q4_k_s": 45,
    "q4_k_m": 50,
    "q4_1": 52,
    "q5_0": 55,
    "q5_k_s": 58,
    "q5_k_m": 62,
    "q5_1": 64,
    "q6_k": 70,
    "q8_0": 80,
    "fp8": 82,
    "f16": 90,
    "fp16": 90,
    "bf16": 90,
    "f32": 95,
    "fp32": 95,
}

_KV_CACHE_DTYPE_FACTOR: dict[str, float] = {
    "f32": 2.0,
    "f16": 1.0,
    "bf16": 1.0,
    "q8_0": 0.55,
    "q5_1": 0.40,
    "q5_0": 0.38,
    "q4_1": 0.34,
    "q4_0": 0.30,
    "iq4_nl": 0.30,
}

_STANDARD_PRESET_DEFAULTS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("low_mem", {"ctx_size": 4096, "batch_size": 256, "parallel": 1}),
    ("medium_ctx", {"ctx_size": 16384, "batch_size": 512, "parallel": 1}),
    ("max_context", {"ctx_size": 32768, "batch_size": 512, "parallel": 1}),
)

_QUANT_TOKEN_RE = re.compile(
    r"(?:^|[._\-/])("
    + "|".join(sorted(_QUANT_BITS_PER_WEIGHT.keys(), key=len, reverse=True))
    + r")(?:$|[._\-/])",
    re.IGNORECASE,
)

CommandRunner = Callable[[Sequence[str], float], tuple[int, str]]
WhichFn = Callable[[str], str | None]


def _round_gb(num_bytes: int | None) -> float | None:
    if num_bytes is None:
        return None
    return round(num_bytes / _GIB, 2)


def _bytes_to_mb(num_bytes: int | None) -> int | None:
    if num_bytes is None:
        return None
    return num_bytes // _MIB


@dataclass(frozen=True)
class GpuDevice:
    """Offline description of one locally detected GPU accelerator."""

    name: str
    vendor: GpuVendor
    vram_bytes: int | None
    vram_free_bytes: int | None = None
    unified_memory: bool = False

    @property
    def vram_gb(self) -> float | None:
        return _round_gb(self.vram_bytes)

    @property
    def vram_free_gb(self) -> float | None:
        return _round_gb(self.vram_free_bytes)

    @property
    def vram_mb(self) -> int | None:
        return _bytes_to_mb(self.vram_bytes)

    @property
    def vram_free_mb(self) -> int | None:
        return _bytes_to_mb(self.vram_free_bytes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vendor": self.vendor,
            "vram_bytes": self.vram_bytes,
            "vram_mb": self.vram_mb,
            "vram_free_bytes": self.vram_free_bytes,
            "vram_free_mb": self.vram_free_mb,
            "unified_memory": self.unified_memory,
        }


@dataclass(frozen=True)
class HardwareProfile:
    """Offline local host hardware estimate (0 network calls, 0 telemetry)."""

    platform: str
    arch: str
    cpu_cores_logical: int
    cpu_cores_physical: int | None = None
    total_ram_bytes: int | None = None
    available_ram_bytes: int | None = None
    unified_memory: bool = False
    gpus: tuple[GpuDevice, ...] = ()
    total_vram_bytes: int | None = None
    available_vram_bytes: int | None = None
    is_estimate: bool = True
    estimate_note: str = ESTIMATE_NOTE
    probe_sources: tuple[str, ...] = ()

    @property
    def total_ram_gb(self) -> float | None:
        return _round_gb(self.total_ram_bytes)

    @property
    def available_ram_gb(self) -> float | None:
        return _round_gb(self.available_ram_bytes)

    @property
    def total_vram_gb(self) -> float | None:
        return _round_gb(self.total_vram_bytes)

    @property
    def available_vram_gb(self) -> float | None:
        return _round_gb(self.available_vram_bytes)

    @property
    def total_ram_mb(self) -> int | None:
        return _bytes_to_mb(self.total_ram_bytes)

    @property
    def available_ram_mb(self) -> int | None:
        return _bytes_to_mb(self.available_ram_bytes)

    @property
    def total_vram_mb(self) -> int | None:
        return _bytes_to_mb(self.total_vram_bytes)

    @property
    def available_vram_mb(self) -> int | None:
        return _bytes_to_mb(self.available_vram_bytes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "arch": self.arch,
            "cpu_cores_logical": self.cpu_cores_logical,
            "cpu_cores_physical": self.cpu_cores_physical,
            "total_ram_bytes": self.total_ram_bytes,
            "total_ram_mb": self.total_ram_mb,
            "available_ram_bytes": self.available_ram_bytes,
            "available_ram_mb": self.available_ram_mb,
            "unified_memory": self.unified_memory,
            "gpus": [gpu.to_dict() for gpu in self.gpus],
            "total_vram_bytes": self.total_vram_bytes,
            "total_vram_mb": self.total_vram_mb,
            "available_vram_bytes": self.available_vram_bytes,
            "available_vram_mb": self.available_vram_mb,
            "is_estimate": self.is_estimate,
            "estimate_note": self.estimate_note,
            "probe_sources": list(self.probe_sources),
        }


@dataclass(frozen=True)
class ModelVariantRecommendation:
    """Ranked fit estimate for one (quantization, launch_preset) combination."""

    model_id: str
    catalog: str
    quantization: str
    preset: str
    engine: str | None
    fit: FitStatus
    estimated_memory_bytes: int
    available_memory_bytes: int | None
    memory_ratio: float | None
    context_length: int | None
    weights_bytes: int
    kv_cache_bytes: int
    runtime_overhead_bytes: int
    offload_strategy: OffloadStrategy
    reason: str
    is_estimate: bool = True
    estimate_note: str = ESTIMATE_NOTE
    artifact: dict[str, Any] | None = None
    preset_params: dict[str, Any] = field(default_factory=dict)

    @property
    def estimated_memory_gb(self) -> float:
        return round(self.estimated_memory_bytes / _GIB, 2)

    @property
    def available_memory_gb(self) -> float | None:
        return _round_gb(self.available_memory_bytes)

    @property
    def estimated_memory_mb(self) -> int:
        return self.estimated_memory_bytes // _MIB

    @property
    def available_memory_mb(self) -> int | None:
        return _bytes_to_mb(self.available_memory_bytes)

    @property
    def memory_ratio_milli(self) -> int | None:
        if self.memory_ratio is None or not math.isfinite(self.memory_ratio):
            return None
        return round(self.memory_ratio * 1000)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "catalog": self.catalog,
            "quantization": self.quantization,
            "preset": self.preset,
            "engine": self.engine,
            "fit": self.fit,
            "estimated_memory_bytes": self.estimated_memory_bytes,
            "estimated_memory_mb": self.estimated_memory_mb,
            "available_memory_bytes": self.available_memory_bytes,
            "available_memory_mb": self.available_memory_mb,
            "memory_ratio_milli": self.memory_ratio_milli,
            "context_length": self.context_length,
            "weights_bytes": self.weights_bytes,
            "kv_cache_bytes": self.kv_cache_bytes,
            "runtime_overhead_bytes": self.runtime_overhead_bytes,
            "offload_strategy": self.offload_strategy,
            "reason": self.reason,
            "is_estimate": self.is_estimate,
            "estimate_note": self.estimate_note,
            "preset_params": dict(self.preset_params),
        }


@dataclass(frozen=True)
class ModelRecommendationReport:
    """Complete offline hardware-fit recommendation report for a catalog model."""

    model_id: str
    catalog: str
    hardware: HardwareProfile
    recommendations: tuple[ModelVariantRecommendation, ...]
    best: ModelVariantRecommendation | None
    is_estimate: bool = True
    estimate_note: str = ESTIMATE_NOTE

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "catalog": self.catalog,
            "hardware": self.hardware.to_dict(),
            "best": self.best.to_dict() if self.best is not None else None,
            "recommendations": [rec.to_dict() for rec in self.recommendations],
            "is_estimate": self.is_estimate,
            "estimate_note": self.estimate_note,
        }


# ---------------------------------------------------------------------------
# Local OS Parsers (pure offline functions, easily unit-tested)
# ---------------------------------------------------------------------------

def _default_run_cmd(argv: Sequence[str], timeout: float) -> tuple[int, str]:
    """Run a local read-only system probe binary with scrubbed minimal env."""
    env: dict[str, str] = {}
    for key in ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    return completed.returncode, completed.stdout


def parse_proc_meminfo(text: str) -> tuple[int | None, int | None]:
    """Parse Linux ``/proc/meminfo`` returning ``(total_ram_bytes, available_ram_bytes)``."""
    values_kb: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        tokens = rest.strip().split()
        if not tokens:
            continue
        try:
            num = int(tokens[0])
        except ValueError:
            continue
        unit = tokens[1].lower() if len(tokens) > 1 else "kb"
        if unit == "kb":
            values_kb[key.strip()] = num * 1024
        elif unit == "mb":
            values_kb[key.strip()] = num * _MIB
        elif unit == "b":
            values_kb[key.strip()] = num
        else:
            values_kb[key.strip()] = num * 1024

    total = values_kb.get("MemTotal")
    available = values_kb.get("MemAvailable")
    if available is None and "MemFree" in values_kb:
        available = (
            values_kb["MemFree"]
            + values_kb.get("Buffers", 0)
            + values_kb.get("Cached", 0)
        )
        if total is not None:
            available = min(available, total)
    return total, available


def parse_nvidia_smi_csv(text: str) -> tuple[GpuDevice, ...]:
    """Parse ``nvidia-smi --query-gpu=name,memory.total,memory.free --format=csv,noheader,nounits``."""
    devices: list[GpuDevice] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        name = parts[0] or "NVIDIA GPU"
        total_mib = _parse_optional_nonneg_float(parts[1])
        free_mib = _parse_optional_nonneg_float(parts[2]) if len(parts) >= 3 else None
        if total_mib is None:
            continue
        devices.append(
            GpuDevice(
                name=name,
                vendor="nvidia",
                vram_bytes=int(total_mib * _MIB),
                vram_free_bytes=int(free_mib * _MIB) if free_mib is not None else None,
                unified_memory=False,
            )
        )
    return tuple(devices)


def parse_rocm_smi_output(text: str) -> tuple[GpuDevice, ...]:
    """Parse ``rocm-smi --showmeminfo vram --json`` (or fallback plain text) output."""
    stripped = text.strip()
    if not stripped:
        return ()
    devices: list[GpuDevice] = []
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, Mapping):
            for card_key, card_val in sorted(doc.items()):
                if not isinstance(card_val, Mapping):
                    continue
                total_raw = card_val.get("VRAM Total Memory (B)")
                used_raw = card_val.get("VRAM Total Used Memory (B)")
                total_b = _parse_optional_nonneg_int(total_raw)
                used_b = _parse_optional_nonneg_int(used_raw)
                if total_b is None:
                    continue
                free_b = max(0, total_b - used_b) if used_b is not None else None
                devices.append(
                    GpuDevice(
                        name=f"AMD GPU ({card_key})",
                        vendor="amd",
                        vram_bytes=total_b,
                        vram_free_bytes=free_b,
                        unified_memory=False,
                    )
                )
            if devices:
                return tuple(devices)

    # Plain-text fallback: lines like "GPU[0] : VRAM Total Memory (B): 17163091968"
    totals: dict[str, int] = {}
    used: dict[str, int] = {}
    for line in stripped.splitlines():
        m_total = re.search(r"(GPU\[\d+\]).*VRAM Total Memory \(B\)\s*:\s*(\d+)", line)
        if m_total:
            totals[m_total.group(1)] = int(m_total.group(2))
            continue
        m_used = re.search(r"(GPU\[\d+\]).*VRAM Total Used Memory \(B\)\s*:\s*(\d+)", line)
        if m_used:
            used[m_used.group(1)] = int(m_used.group(2))
    for gpu_id in sorted(totals.keys()):
        total_b = totals[gpu_id]
        used_b = used.get(gpu_id)
        free_b = max(0, total_b - used_b) if used_b is not None else None
        devices.append(
            GpuDevice(
                name=f"AMD {gpu_id}",
                vendor="amd",
                vram_bytes=total_b,
                vram_free_bytes=free_b,
                unified_memory=False,
            )
        )
    return tuple(devices)


def parse_macos_vm_stat(text: str, *, default_page_size: int = 16384) -> int | None:
    """Estimate available macOS memory bytes from ``vm_stat`` output."""
    page_size = default_page_size
    m_page = re.search(r"page size of (\d+) bytes", text)
    if m_page:
        try:
            parsed_page = int(m_page.group(1))
            if parsed_page > 0:
                page_size = parsed_page
        except ValueError:
            pass
    counts: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        val_str = rest.strip().rstrip(".")
        if val_str.isdigit():
            counts[key.strip().lower()] = int(val_str)
    free_pages = (
        counts.get("pages free", 0)
        + counts.get("pages inactive", 0)
        + counts.get("pages speculative", 0)
        + counts.get("pages purgeable", 0)
    )
    if free_pages <= 0:
        return None
    return free_pages * page_size


def _parse_optional_nonneg_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(str(raw).strip())
    except ValueError:
        return None
    if not math.isfinite(val) or val < 0:
        return None
    return val


def _parse_optional_nonneg_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = int(str(raw).strip())
    except ValueError:
        return None
    return val if val >= 0 else None


def _probe_windows_memory() -> tuple[int | None, int | None]:
    """Query physical RAM via Windows ``GlobalMemoryStatusEx`` (offline)."""
    if sys.platform != "win32":
        return None, None
    from ctypes import wintypes

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is not None:
        try:
            kernel32 = win_dll("kernel32", use_last_error=True)
        except OSError:
            return None, None
    else:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return None, None
        kernel32 = windll.kernel32

    class _MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_uint32),
            ("dwMemoryLoad", ctypes.c_uint32),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    status = _MemoryStatusEx()
    status.dwLength = ctypes.sizeof(_MemoryStatusEx)
    try:
        fn = kernel32.GlobalMemoryStatusEx
        fn.argtypes = [ctypes.POINTER(_MemoryStatusEx)]
        fn.restype = wintypes.BOOL
        ok = fn(ctypes.byref(status))
    except OSError:
        return None, None
    if not ok:
        return None, None
    return int(status.ullTotalPhys), int(status.ullAvailPhys)


def _probe_linux_physical_cores(cpuinfo_path: Path = Path("/proc/cpuinfo")) -> int | None:
    try:
        text = cpuinfo_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    pairs: set[tuple[str, str]] = set()
    phys_id: str | None = None
    core_id: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if phys_id is not None and core_id is not None:
                pairs.add((phys_id, core_id))
            phys_id = None
            core_id = None
            continue
        if stripped.startswith("physical id"):
            phys_id = stripped.partition(":")[2].strip()
        elif stripped.startswith("core id"):
            core_id = stripped.partition(":")[2].strip()
    if phys_id is not None and core_id is not None:
        pairs.add((phys_id, core_id))
    return len(pairs) if pairs else None


def _probe_gpu_tools(
    *,
    run_cmd: CommandRunner,
    which_fn: WhichFn,
    sources: list[str],
) -> tuple[GpuDevice, ...]:
    """Optionally probe local ``nvidia-smi`` and ``rocm-smi`` (non-fatal if absent)."""
    gpus: list[GpuDevice] = []
    nvidia_bin = which_fn("nvidia-smi")
    if nvidia_bin:
        rc, out = run_cmd(
            [
                nvidia_bin,
                "--query-gpu=name,memory.total,memory.free",
                "--format=csv,noheader,nounits",
            ],
            3.0,
        )
        if rc == 0 and out.strip():
            parsed = parse_nvidia_smi_csv(out)
            if parsed:
                gpus.extend(parsed)
                sources.append("nvidia-smi")
    rocm_bin = which_fn("rocm-smi")
    if rocm_bin:
        rc, out = run_cmd([rocm_bin, "--showmeminfo", "vram", "--json"], 3.0)
        if rc == 0 and out.strip():
            parsed = parse_rocm_smi_output(out)
            if parsed:
                gpus.extend(parsed)
                sources.append("rocm-smi")
    return tuple(gpus)


def probe_hardware(
    *,
    platform_name: str | None = None,
    arch: str | None = None,
    meminfo_path: Path | None = None,
    cpuinfo_path: Path | None = None,
    run_cmd: CommandRunner | None = None,
    which_fn: WhichFn | None = None,
    windows_memory_probe: Callable[[], tuple[int | None, int | None]] | None = None,
) -> HardwareProfile:
    """Probe local host hardware strictly offline (0 network calls, 0 telemetry)."""
    plat = platform_name if platform_name is not None else sys.platform
    machine_arch = (arch if arch is not None else platform.machine()) or "unknown"
    runner = run_cmd if run_cmd is not None else _default_run_cmd
    locator = which_fn if which_fn is not None else shutil.which

    sources: list[str] = ["os_cpu_count"]
    logical_cores = max(1, os.cpu_count() or 1)
    physical_cores: int | None = None
    total_ram: int | None = None
    avail_ram: int | None = None
    unified_memory = False
    gpus: tuple[GpuDevice, ...] = ()

    if plat.startswith("linux"):
        mi_path = meminfo_path if meminfo_path is not None else Path("/proc/meminfo")
        try:
            mem_text = mi_path.read_text(encoding="utf-8", errors="replace")
            total_ram, avail_ram = parse_proc_meminfo(mem_text)
            if total_ram is not None:
                sources.append("proc_meminfo")
        except OSError:
            pass
        ci_path = cpuinfo_path if cpuinfo_path is not None else Path("/proc/cpuinfo")
        physical_cores = _probe_linux_physical_cores(ci_path)
        gpus = _probe_gpu_tools(run_cmd=runner, which_fn=locator, sources=sources)

    elif plat == "darwin":
        sysctl_bin = locator("sysctl") or "/usr/sbin/sysctl"
        rc, out = runner([sysctl_bin, "-n", "hw.memsize"], 2.0)
        if rc == 0:
            parsed_mem = _parse_optional_nonneg_int(out)
            if parsed_mem is not None and parsed_mem > 0:
                total_ram = parsed_mem
                sources.append("macos_sysctl")
        rc_p, out_p = runner([sysctl_bin, "-n", "hw.physicalcpu"], 2.0)
        if rc_p == 0:
            parsed_p = _parse_optional_nonneg_int(out_p)
            if parsed_p and parsed_p > 0:
                physical_cores = parsed_p
        rc_l, out_l = runner([sysctl_bin, "-n", "hw.logicalcpu"], 2.0)
        if rc_l == 0:
            parsed_l = _parse_optional_nonneg_int(out_l)
            if parsed_l and parsed_l > 0:
                logical_cores = parsed_l
        vm_stat_bin = locator("vm_stat") or "/usr/bin/vm_stat"
        rc_v, out_v = runner([vm_stat_bin], 2.0)
        if rc_v == 0 and out_v.strip():
            avail_ram = parse_macos_vm_stat(out_v)
            if avail_ram is not None and total_ram is not None:
                avail_ram = min(avail_ram, total_ram)
                sources.append("macos_vm_stat")
        if avail_ram is None and total_ram is not None:
            avail_ram = int(total_ram * 0.75)

        if machine_arch.lower() in {"arm64", "aarch64"} and total_ram is not None:
            unified_memory = True
            # Apple Silicon unified memory exposes roughly ~75% of RAM as Metal working set.
            metal_total = int(total_ram * 0.75)
            metal_free = min(avail_ram, metal_total) if avail_ram is not None else metal_total
            gpus = (
                GpuDevice(
                    name="Apple Silicon Unified GPU",
                    vendor="apple",
                    vram_bytes=metal_total,
                    vram_free_bytes=metal_free,
                    unified_memory=True,
                ),
            )

    elif plat == "win32":
        win_probe = windows_memory_probe if windows_memory_probe is not None else _probe_windows_memory
        total_ram, avail_ram = win_probe()
        if total_ram is not None:
            sources.append("windows_global_memory_status_ex")
        gpus = _probe_gpu_tools(run_cmd=runner, which_fn=locator, sources=sources)

    else:
        # Generic POSIX fallback using sysconf when available.
        if hasattr(os, "sysconf"):
            try:
                page_size = int(os.sysconf("SC_PAGE_SIZE"))
                phys_pages = int(os.sysconf("SC_PHYS_PAGES"))
                if page_size > 0 and phys_pages > 0:
                    total_ram = page_size * phys_pages
                    sources.append("posix_sysconf")
            except (OSError, ValueError):
                pass

    total_vram: int | None = None
    avail_vram: int | None = None
    if gpus:
        vram_totals = [g.vram_bytes for g in gpus if g.vram_bytes is not None]
        if vram_totals:
            total_vram = sum(vram_totals)
        vram_frees = [g.vram_free_bytes for g in gpus if g.vram_free_bytes is not None]
        if vram_frees and len(vram_frees) == len(gpus):
            avail_vram = sum(vram_frees)
        elif total_vram is not None:
            avail_vram = int(total_vram * 0.85)

    return HardwareProfile(
        platform=plat,
        arch=machine_arch,
        cpu_cores_logical=logical_cores,
        cpu_cores_physical=physical_cores,
        total_ram_bytes=total_ram,
        available_ram_bytes=avail_ram,
        unified_memory=unified_memory,
        gpus=gpus,
        total_vram_bytes=total_vram,
        available_vram_bytes=avail_vram,
        is_estimate=True,
        estimate_note=ESTIMATE_NOTE,
        probe_sources=tuple(sources),
    )


# ---------------------------------------------------------------------------
# Offline Model Variant Ranking & Memory Fit Estimation
# ---------------------------------------------------------------------------

def _normalize_quant_label(raw: str | None) -> str:
    if not raw:
        return "default"
    return raw.strip().lower()


def _infer_quant_from_artifact(artifact: Mapping[str, Any], fallback: str | None) -> str:
    for key in ("quantization", "quant"):
        val = artifact.get(key)
        if isinstance(val, str) and val.strip():
            return _normalize_quant_label(val)
    for key in ("id", "rel_path", "filename", "source", "url"):
        val = artifact.get(key)
        if isinstance(val, str):
            match = _QUANT_TOKEN_RE.search(val)
            if match:
                return match.group(1).lower()
    return _normalize_quant_label(fallback)


def _extract_artifact_size_bytes(artifact: Mapping[str, Any]) -> int | None:
    for key in ("expected_size", "size", "size_bytes", "bytes"):
        val = artifact.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    files = artifact.get("files")
    if isinstance(files, list) and files:
        total = 0
        for item in files:
            if not isinstance(item, Mapping):
                continue
            sz = item.get("expected_size") if "expected_size" in item else item.get("size")
            if isinstance(sz, int) and not isinstance(sz, bool) and sz > 0:
                total += sz
        if total > 0:
            return total
    return None


def _estimate_weights_bytes(
    *,
    quant: str,
    artifact: Mapping[str, Any] | None,
    params_billions: float | None,
    min_ram_gb: float | None,
    min_vram_gb: float | None,
) -> int:
    if artifact is not None:
        exact = _extract_artifact_size_bytes(artifact)
        if exact is not None:
            return exact
    if params_billions is not None and params_billions > 0:
        bpw = _QUANT_BITS_PER_WEIGHT.get(quant.lower(), 5.0)
        return max(128 * _MIB, int(params_billions * 1e9 * (bpw / 8.0)))
    floor_gb = min_vram_gb if min_vram_gb is not None else min_ram_gb
    if floor_gb is not None and floor_gb > 0:
        return int(floor_gb * _GIB * 0.75)
    return 4 * _GIB


def _estimate_kv_cache_bytes(
    *,
    ctx_size: int,
    params_billions: float | None,
    parallel: int,
    cache_type_k: str | None,
    cache_type_v: str | None,
) -> int:
    params = params_billions if (params_billions is not None and params_billions > 0) else 7.0
    # Conservative offline GQA/MHA estimate (~16 KiB/token per 1B params in FP16).
    bytes_per_token_fp16 = max(32 * 1024, int(params * 16 * 1024))
    fk = _KV_CACHE_DTYPE_FACTOR.get((cache_type_k or "f16").lower(), 1.0)
    fv = _KV_CACHE_DTYPE_FACTOR.get((cache_type_v or "f16").lower(), 1.0)
    factor = (fk + fv) / 2.0
    return int(bytes_per_token_fp16 * max(128, ctx_size) * max(1, parallel) * factor)


def _effective_presets(
    declared_presets: Mapping[str, Mapping[str, Any]],
    model_context_length: int | None,
) -> list[tuple[str, dict[str, Any]]]:
    if declared_presets:
        return [(name, dict(params)) for name, params in sorted(declared_presets.items())]
    max_ctx = model_context_length if (model_context_length and model_context_length > 0) else 32768
    synthesized: list[tuple[str, dict[str, Any]]] = []
    for name, defaults in _STANDARD_PRESET_DEFAULTS:
        params = dict(defaults)
        if name == "low_mem":
            params["ctx_size"] = min(4096, max_ctx)
        elif name == "medium_ctx":
            params["ctx_size"] = min(16384, max_ctx)
        elif name == "max_context":
            params["ctx_size"] = max_ctx
        synthesized.append((name, params))
    return synthesized


def _evaluate_memory_fit(
    hardware: HardwareProfile,
    estimated_bytes: int,
    *,
    min_ram_gb: float | None,
    min_vram_gb: float | None,
) -> tuple[FitStatus, OffloadStrategy, int | None, float | None, str]:
    avail_ram = hardware.available_ram_bytes
    if avail_ram is None and hardware.total_ram_bytes is not None:
        avail_ram = int(hardware.total_ram_bytes * 0.80)

    avail_vram = hardware.available_vram_bytes
    if avail_vram is None and hardware.total_vram_bytes is not None:
        avail_vram = int(hardware.total_vram_bytes * 0.85)

    # Determine offload strategy & effective memory budget.
    if hardware.unified_memory and avail_vram is not None:
        strategy: OffloadStrategy = "unified_memory"
        budget: int | None = avail_vram
    elif avail_vram is not None and avail_vram > 0:
        if estimated_bytes <= int(avail_vram * 0.95):
            strategy = "gpu_full"
            budget = avail_vram
        elif avail_ram is not None and avail_ram > 0:
            strategy = "hybrid_cpu_gpu"
            budget = avail_vram + avail_ram
        else:
            strategy = "gpu_full"
            budget = avail_vram
    else:
        strategy = "cpu_only"
        budget = avail_ram

    if budget is None or budget <= 0:
        return (
            "tight",
            strategy,
            None,
            None,
            "Host memory unavailable offline; unable to confirm headroom",
        )

    ratio = estimated_bytes / budget

    # Enforce explicit catalog minimum RAM/VRAM floors if total hardware is below them.
    if (
        min_ram_gb is not None
        and hardware.total_ram_bytes is not None
        and hardware.total_ram_bytes < int(min_ram_gb * _GIB * 0.98)
    ):
        return (
            "too_large",
            strategy,
            budget,
            ratio,
            f"Requires >= {min_ram_gb:.1f} GiB RAM (host has {hardware.total_ram_gb:.2f} GiB)",
        )
    if (
        min_vram_gb is not None
        and not hardware.unified_memory
        and hardware.total_vram_bytes is not None
        and hardware.total_vram_bytes < int(min_vram_gb * _GIB * 0.98)
        and strategy == "gpu_full"
    ):
        return (
            "too_large",
            strategy,
            budget,
            ratio,
            f"Requires >= {min_vram_gb:.1f} GiB VRAM (host GPU has {hardware.total_vram_gb:.2f} GiB)",
        )

    if ratio <= 0.75:
        fit: FitStatus = "recommended"
        reason = (
            f"Estimated {estimated_bytes / _GIB:.2f} GiB fits comfortably in "
            f"{budget / _GIB:.2f} GiB ({strategy}, {ratio * 100:.0f}%)"
        )
    elif ratio <= 0.95:
        fit = "tight"
        reason = (
            f"Estimated {estimated_bytes / _GIB:.2f} GiB is tight against "
            f"{budget / _GIB:.2f} GiB ({strategy}, {ratio * 100:.0f}%)"
        )
    else:
        fit = "too_large"
        reason = (
            f"Estimated {estimated_bytes / _GIB:.2f} GiB exceeds available "
            f"{budget / _GIB:.2f} GiB ({strategy}, {ratio * 100:.0f}%)"
        )
    return fit, strategy, budget, ratio, reason


def recommend_model_variants(
    hardware: HardwareProfile,
    model_entry: CatalogModelEntry | Mapping[str, Any],
) -> ModelRecommendationReport:
    """Rank quantization + closed launch preset combinations against local ``hardware``."""
    params_billions: float | None
    min_ram_gb: float | None
    min_vram_gb: float | None
    if isinstance(model_entry, CatalogModelEntry):
        model_id = model_entry.id
        catalog_name = model_entry.catalog
        params_billions = model_entry.params_billions
        default_quant = model_entry.quantization
        context_length = model_entry.context_length
        min_ram_gb = model_entry.min_ram_gb
        min_vram_gb = model_entry.min_vram_gb
        engines = model_entry.engines
        artifacts: Sequence[Mapping[str, Any]] = model_entry.artifacts
        declared_presets: Mapping[str, Mapping[str, Any]] = model_entry.launch_presets
    else:
        model_id = str(model_entry.get("id", "unknown"))
        catalog_name = str(model_entry.get("catalog", ""))
        raw_pb = model_entry.get("params_billions")
        params_billions = float(raw_pb) if isinstance(raw_pb, (int, float)) and not isinstance(raw_pb, bool) else None
        raw_q = model_entry.get("quantization")
        default_quant = str(raw_q) if isinstance(raw_q, str) else None
        raw_ctx = model_entry.get("context_length")
        context_length = int(raw_ctx) if isinstance(raw_ctx, int) and not isinstance(raw_ctx, bool) else None
        raw_mram = model_entry.get("min_ram_gb")
        min_ram_gb = float(raw_mram) if isinstance(raw_mram, (int, float)) and not isinstance(raw_mram, bool) else None
        raw_mvram = model_entry.get("min_vram_gb")
        min_vram_gb = (
            float(raw_mvram) if isinstance(raw_mvram, (int, float)) and not isinstance(raw_mvram, bool) else None
        )
        raw_eng = model_entry.get("engines", ())
        engines = tuple(str(e) for e in raw_eng) if isinstance(raw_eng, (list, tuple)) else ()
        raw_art = model_entry.get("artifacts", ())
        artifacts = tuple(a for a in raw_art if isinstance(a, Mapping)) if isinstance(raw_art, (list, tuple)) else ()
        raw_pres = model_entry.get("launch_presets", {})
        declared_presets = (
            {str(k): v for k, v in raw_pres.items() if isinstance(v, Mapping)}
            if isinstance(raw_pres, Mapping)
            else {}
        )

    preferred_engine = engines[0] if engines else None

    # Deduplicate variants by quantization while keeping artifact metadata.
    quant_variants: list[tuple[str, dict[str, Any] | None]] = []
    seen_quants: set[str] = set()
    for art in artifacts:
        q = _infer_quant_from_artifact(art, default_quant)
        if q not in seen_quants:
            seen_quants.add(q)
            quant_variants.append((q, dict(art)))
    if not quant_variants:
        quant_variants.append((_normalize_quant_label(default_quant), None))

    presets = _effective_presets(declared_presets, context_length)
    recommendations: list[ModelVariantRecommendation] = []

    for quant, variant_art in quant_variants:
        weights_bytes = _estimate_weights_bytes(
            quant=quant,
            artifact=variant_art,
            params_billions=params_billions,
            min_ram_gb=min_ram_gb,
            min_vram_gb=min_vram_gb,
        )
        art_engine = variant_art.get("engine") if isinstance(variant_art, Mapping) else None
        engine_name = str(art_engine) if isinstance(art_engine, str) and art_engine else preferred_engine
        for preset_name, preset_params in presets:
            raw_p_ctx = preset_params.get("ctx_size")
            p_ctx = (
                int(raw_p_ctx)
                if isinstance(raw_p_ctx, int) and not isinstance(raw_p_ctx, bool) and raw_p_ctx > 0
                else (context_length or 8192)
            )
            raw_par = preset_params.get("parallel", 1)
            parallel = int(raw_par) if isinstance(raw_par, int) and not isinstance(raw_par, bool) and raw_par > 0 else 1
            ck = preset_params.get("cache_type_k")
            cv = preset_params.get("cache_type_v")
            kv_bytes = _estimate_kv_cache_bytes(
                ctx_size=p_ctx,
                params_billions=params_billions,
                parallel=parallel,
                cache_type_k=str(ck) if isinstance(ck, str) else None,
                cache_type_v=str(cv) if isinstance(cv, str) else None,
            )
            overhead_bytes = max(512 * _MIB, int(weights_bytes * 0.12))
            est_total = weights_bytes + kv_bytes + overhead_bytes

            fit, strategy, budget, ratio, reason = _evaluate_memory_fit(
                hardware,
                est_total,
                min_ram_gb=min_ram_gb,
                min_vram_gb=min_vram_gb,
            )
            recommendations.append(
                ModelVariantRecommendation(
                    model_id=model_id,
                    catalog=catalog_name,
                    quantization=quant,
                    preset=preset_name,
                    engine=engine_name,
                    fit=fit,
                    estimated_memory_bytes=est_total,
                    available_memory_bytes=budget,
                    memory_ratio=ratio,
                    context_length=p_ctx,
                    weights_bytes=weights_bytes,
                    kv_cache_bytes=kv_bytes,
                    runtime_overhead_bytes=overhead_bytes,
                    offload_strategy=strategy,
                    reason=reason,
                    is_estimate=True,
                    estimate_note=ESTIMATE_NOTE,
                    artifact=variant_art,
                    preset_params=dict(preset_params),
                )
            )

    fit_order: dict[FitStatus, int] = {"recommended": 0, "tight": 1, "too_large": 2}
    strategy_order: dict[OffloadStrategy, int] = {
        "gpu_full": 0,
        "unified_memory": 0,
        "hybrid_cpu_gpu": 1,
        "cpu_only": 2,
    }

    def _rank_key(rec: ModelVariantRecommendation) -> tuple[Any, ...]:
        q_rank = _QUANT_QUALITY_RANK.get(rec.quantization.lower(), 48)
        ctx_val = rec.context_length or 0
        if rec.fit == "recommended":
            # Among comfortably fitting variants, prefer GPU/unified, higher quality quant, larger context.
            return (
                fit_order[rec.fit],
                strategy_order[rec.offload_strategy],
                -q_rank,
                -ctx_val,
                rec.estimated_memory_bytes,
                rec.quantization,
                rec.preset,
            )
        if rec.fit == "tight":
            # Among tight variants, prefer lower memory pressure and GPU/unified.
            return (
                fit_order[rec.fit],
                strategy_order[rec.offload_strategy],
                rec.memory_ratio if rec.memory_ratio is not None else 9.9,
                -q_rank,
                rec.quantization,
                rec.preset,
            )
        # Too large: smallest footprint first so user sees closest option.
        return (
            fit_order[rec.fit],
            rec.estimated_memory_bytes,
            rec.quantization,
            rec.preset,
        )

    ranked = tuple(sorted(recommendations, key=_rank_key))
    best = next((r for r in ranked if r.fit in {"recommended", "tight"}), None)
    return ModelRecommendationReport(
        model_id=model_id,
        catalog=catalog_name,
        hardware=hardware,
        recommendations=ranked,
        best=best,
        is_estimate=True,
        estimate_note=ESTIMATE_NOTE,
    )


__all__ = [
    "ESTIMATE_NOTE",
    "FitStatus",
    "GpuDevice",
    "GpuVendor",
    "HardwareProfile",
    "ModelRecommendationReport",
    "ModelVariantRecommendation",
    "OffloadStrategy",
    "parse_macos_vm_stat",
    "parse_nvidia_smi_csv",
    "parse_proc_meminfo",
    "parse_rocm_smi_output",
    "probe_hardware",
    "recommend_model_variants",
]
