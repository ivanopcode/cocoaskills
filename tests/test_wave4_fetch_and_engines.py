"""Wave 4 tests: offline hardware probe, confined model fetchers & CAS, closed engine compiler.

Covers deterministic single-verdict tests with positive controls across:
- Offline hardware detection & variant fit recommendations (0 network calls, labeled estimates).
- Zero-trust 0700 staging, CAS promotion, deterministic curator-model-bundle-sha256/2,
  and confined https / huggingface / local_file / opt-in bittorrent / external plugin fetchers.
- Closed LaunchPresetParams, llama-server hardened flag compiler, short <=96B 0700 UDS path,
  LLAMA_ARG_* / loader / proxy env scrubbing, operator_extra_args allowlist/forbiddance,
  and symlink-and-target custody + hardened content-addressed binary closure copy.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
from typing import Any

import httpx
import pytest

from csk.catalog import CatalogModelEntry
from csk.exit_codes import EXIT_IO, EXIT_POLICY, classify_exception
from csk.model_engines import (
    DEFAULT_LAUNCH_PRESETS,
    MAX_UDS_PATH_BYTES,
    SUPPORTED_ENGINES,
    LaunchPresetParams,
    ModelEngineError,
    build_engine_env,
    compile_engine_command,
    compute_executable_closure_sha256,
    parse_launch_preset,
    prepare_executable_closure,
    short_uds_path,
    validate_operator_extra_args,
    verify_executable_custody,
    verify_uds_socket_custody,
)
from csk.model_fetchers import (
    BUNDLE_DIGEST_SCHEME,
    BitTorrentFetcher,
    FetchArtifactSpec,
    FetchFileSpec,
    FetchPolicy,
    HttpsFetcher,
    HuggingFaceFetcher,
    LocalFileFetcher,
    ModelCasStore,
    ModelFetcherError,
    cleanup_publication_journal,
    collect_staging_and_journal_digests,
    compute_bundle_sha256,
    fetch_model_artifact,
    list_fetchers,
    parse_catalog_artifact,
    register_fetcher_plugin,
    unregister_fetcher_plugin,
    validate_rel_posix_path,
)
from csk.model_hardware import (
    ESTIMATE_NOTE,
    GpuDevice,
    HardwareProfile,
    parse_macos_vm_stat,
    parse_nvidia_smi_csv,
    parse_proc_meminfo,
    parse_rocm_smi_output,
    probe_hardware,
    recommend_model_variants,
)

GIB = 1024 * 1024 * 1024


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _bencode(value: Any) -> bytes:
    if isinstance(value, int):
        return f"i{value}e".encode("ascii")
    if isinstance(value, bytes):
        return f"{len(value)}:".encode("ascii") + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(value, list):
        return b"l" + b"".join(_bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        items = sorted(
            ((k.encode("utf-8") if isinstance(k, str) else k, v) for k, v in value.items()),
            key=lambda kv: kv[0],
        )
        return b"d" + b"".join(_bencode(k) + _bencode(v) for k, v in items) + b"e"
    raise TypeError(f"unsupported bencode type: {type(value)}")


def _make_fake_binary(path: Path, body: bytes = b"#!/bin/sh\nexit 0\n", mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _make_key_file(path: Path, key: bytes = b"secret-engine-key-0123456789abcdef\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key)
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


# ===========================================================================
# N24: Offline Local Hardware Probe & Recommendation Ranking
# ===========================================================================


class TestOfflineHardwareProbeAndRecommendations:
    def test_probe_hardware_zero_network_calls_and_estimate_labels(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("hardware probe must never touch the network")

        monkeypatch.setattr(socket, "create_connection", _forbid_network)
        monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

        meminfo = tmp_path / "meminfo"
        meminfo.write_text(
            "MemTotal:       33554432 kB\nMemFree:         8388608 kB\nMemAvailable:   25165824 kB\n",
            encoding="utf-8",
        )
        # Positive control: absent nvidia-smi / rocm-smi is non-fatal.
        hw = probe_hardware(
            platform_name="linux",
            arch="x86_64",
            meminfo_path=meminfo,
            which_fn=lambda _name: None,
        )
        assert hw.is_estimate is True
        assert hw.estimate_note == ESTIMATE_NOTE
        assert hw.total_ram_bytes == 32 * GIB
        assert hw.available_ram_bytes == 24 * GIB
        assert hw.gpus == ()
        assert hw.cpu_cores_logical >= 1
        assert hw.to_dict()["is_estimate"] is True
        assert hw.to_dict()["estimate_note"] == ESTIMATE_NOTE

    def test_probe_hardware_linux_nvidia_and_rocm_parsers(self, tmp_path: Path) -> None:
        meminfo = tmp_path / "meminfo"
        meminfo.write_text(
            "MemTotal:       67108864 kB\nMemAvailable:   50331648 kB\n",
            encoding="utf-8",
        )

        def _fake_which(name: str) -> str | None:
            if name in {"nvidia-smi", "rocm-smi"}:
                return f"/usr/bin/{name}"
            return None

        def _fake_run(argv: Any, _timeout: float) -> tuple[int, str]:
            if "nvidia-smi" in argv[0]:
                return 0, "RTX 4090, 24564, 22000\n"
            if "rocm-smi" in argv[0]:
                return 0, '{"card0": {"VRAM Total Memory (B)": "17179869184", "VRAM Total Used Memory (B)": "1073741824"}}'
            return 1, ""

        hw = probe_hardware(
            platform_name="linux",
            arch="x86_64",
            meminfo_path=meminfo,
            which_fn=_fake_which,
            run_cmd=_fake_run,
        )
        assert len(hw.gpus) == 2
        assert hw.gpus[0].vendor == "nvidia"
        assert hw.gpus[0].vram_bytes == 24564 * 1024 * 1024
        assert hw.gpus[1].vendor == "amd"
        assert hw.gpus[1].vram_bytes == 16 * GIB
        assert hw.gpus[1].vram_free_bytes == 15 * GIB
        assert "nvidia-smi" in hw.probe_sources
        assert "rocm-smi" in hw.probe_sources

        # Direct parser checks including fallback formats.
        tot, avail = parse_proc_meminfo("MemTotal: 16384 kB\nMemFree: 4096 kB\nBuffers: 1024 kB\nCached: 2048 kB\n")
        assert tot == 16384 * 1024
        assert avail == (4096 + 1024 + 2048) * 1024
        assert len(parse_nvidia_smi_csv("L40S, 46068, 45000\n")) == 1
        assert len(parse_rocm_smi_output("GPU[0] : VRAM Total Memory (B): 8589934592\nGPU[0] : VRAM Total Used Memory (B): 1073741824\n")) == 1

    def test_probe_hardware_macos_unified_and_windows(self) -> None:
        def _macos_cmd(argv: Any, _timeout: float) -> tuple[int, str]:
            if argv[-1] == "hw.memsize":
                return 0, str(64 * GIB)
            if argv[-1] == "hw.physicalcpu":
                return 0, "14"
            if argv[-1] == "hw.logicalcpu":
                return 0, "14"
            if "vm_stat" in argv[0]:
                return (
                    0,
                    "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
                    "Pages free:                              1000000.\n"
                    "Pages inactive:                          1000000.\n",
                )
            return 1, ""

        mac_hw = probe_hardware(
            platform_name="darwin",
            arch="arm64",
            which_fn=lambda name: f"/usr/bin/{name}",
            run_cmd=_macos_cmd,
        )
        assert mac_hw.unified_memory is True
        assert mac_hw.total_ram_bytes == 64 * GIB
        assert mac_hw.cpu_cores_physical == 14
        assert mac_hw.gpus and mac_hw.gpus[0].vendor == "apple"
        assert mac_hw.gpus[0].unified_memory is True
        assert parse_macos_vm_stat("page size of 16384 bytes\nPages free: 100.\n") == 100 * 16384

        win_hw = probe_hardware(
            platform_name="win32",
            arch="AMD64",
            which_fn=lambda _name: None,
            windows_memory_probe=lambda: (32 * GIB, 20 * GIB),
        )
        assert win_hw.total_ram_bytes == 32 * GIB
        assert win_hw.available_ram_bytes == 20 * GIB
        assert "windows_global_memory_status_ex" in win_hw.probe_sources

    def test_recommend_model_variants_ranks_fit_tiers_and_presets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            socket,
            "create_connection",
            lambda *a, **kw: (_ for _ in ()).throw(AssertionError("no network")),
        )
        hw = HardwareProfile(
            platform="linux",
            arch="x86_64",
            cpu_cores_logical=16,
            total_ram_bytes=32 * GIB,
            available_ram_bytes=24 * GIB,
            gpus=(GpuDevice(name="RTX 4070", vendor="nvidia", vram_bytes=12 * GIB, vram_free_bytes=11 * GIB),),
            total_vram_bytes=12 * GIB,
            available_vram_bytes=11 * GIB,
        )
        entry = CatalogModelEntry(
            id="coder-7b",
            catalog="corp",
            params_billions=7,
            context_length=32768,
            engines=("llama.cpp",),
            artifacts=(
                {
                    "quantization": "q4_k_m",
                    "rel_path": "coder-7b-q4_k_m.gguf",
                    "expected_size": int(4.5 * GIB),
                    "expected_sha256": "a" * 64,
                    "source": "https://models.corp.example/coder-7b-q4_k_m.gguf",
                },
                {
                    "quantization": "q8_0",
                    "rel_path": "coder-7b-q8_0.gguf",
                    "expected_size": int(8.2 * GIB),
                    "expected_sha256": "b" * 64,
                    "source": "https://models.corp.example/coder-7b-q8_0.gguf",
                },
                {
                    "quantization": "f16",
                    "rel_path": "coder-7b-f16.gguf",
                    "expected_size": int(36 * GIB),
                    "expected_sha256": "c" * 64,
                    "source": "https://models.corp.example/coder-7b-f16.gguf",
                },
            ),
            launch_presets={
                "low_mem": {"ctx_size": 4096, "cache_type_k": "q8_0", "cache_type_v": "q8_0"},
                "medium_ctx": {"ctx_size": 16384},
                "max_context": {"ctx_size": 32768},
            },
        )
        report = recommend_model_variants(hw, entry)
        assert report.is_estimate is True
        assert report.estimate_note == ESTIMATE_NOTE
        assert report.best is not None
        assert report.best.fit == "recommended"
        assert report.best.offload_strategy == "gpu_full"
        assert len(report.recommendations) == 9

        fits = [r.fit for r in report.recommendations]
        assert "recommended" in fits
        assert "too_large" in fits
        # Fit tiers must be non-decreasing: recommended(0) <= tight(1) <= too_large(2).
        tier_map = {"recommended": 0, "tight": 1, "too_large": 2}
        assert [tier_map[f] for f in fits] == sorted(tier_map[f] for f in fits)

        # Tiny 4 GiB host cannot fit a 36 GiB variant (and min_ram_gb blocks all).
        tiny_hw = HardwareProfile(
            platform="linux",
            arch="x86_64",
            cpu_cores_logical=4,
            total_ram_bytes=4 * GIB,
            available_ram_bytes=2 * GIB,
        )
        huge_entry = CatalogModelEntry(
            id="giant-70b",
            catalog="corp",
            params_billions=70,
            min_ram_gb=48,
            engines=("llama.cpp",),
        )
        tiny_report = recommend_model_variants(tiny_hw, huge_entry)
        assert tiny_report.best is None
        assert all(r.fit == "too_large" for r in tiny_report.recommendations)


# ===========================================================================
# N23: Zero-Trust Staging, Bundle Digest, CAS Store & Confined Fetchers
# ===========================================================================


class TestBundleDigestAndPathValidation:
    def test_bundle_sha256_is_permutation_invariant_and_utf8_sorted(self) -> None:
        a = FetchFileSpec(rel_path="weights/shard-00001.gguf", expected_size=12, expected_sha256="1" * 64)
        b = FetchFileSpec(rel_path="config.json", expected_size=4, expected_sha256="2" * 64)
        c = FetchFileSpec(rel_path="tokenizer/vocab-é.json", expected_size=8, expected_sha256="3" * 64)

        d1 = compute_bundle_sha256([a, b, c])
        d2 = compute_bundle_sha256([c, a, b])
        d3 = compute_bundle_sha256([b, c, a])
        assert d1 == d2 == d3
        assert d1.startswith("sha256:") and len(d1) == 71

        # Verify exact domain-separated RFC 8785 JCS UTF-8 byte-sorted transcript (FIX-16).
        from csk.gateway_keychain import jcs_canonicalize

        ordered = sorted(
            [(x.rel_path, x.expected_size, x.expected_sha256) for x in (a, b, c)],
            key=lambda t: t[0].encode("utf-8"),
        )
        canonical_entries = [
            {"rel_path": rel, "bytes": sz, "sha256": sha} for rel, sz, sha in ordered
        ]
        expected_preimage = b"curator-model-bundle-sha256/2\x00" + jcs_canonicalize(canonical_entries)
        assert d1 == "sha256:" + hashlib.sha256(expected_preimage).hexdigest()

    def test_bundle_sha256_refuses_duplicate_rel_path(self) -> None:
        f1 = FetchFileSpec(rel_path="model.gguf", expected_size=10, expected_sha256="a" * 64)
        f2 = FetchFileSpec(rel_path="model.gguf", expected_size=10, expected_sha256="b" * 64)
        with pytest.raises(ModelFetcherError) as exc_info:
            compute_bundle_sha256([f1, f2])
        assert exc_info.value.code == "model_manifest_invalid"

        with pytest.raises(ModelFetcherError) as spec_exc:
            FetchArtifactSpec(fetcher="local_file", source="/tmp/dir", files=(f1, f2))
        assert spec_exc.value.code == "model_manifest_invalid"

    @pytest.mark.parametrize(
        "bad_path",
        [
            "",
            "/etc/passwd",
            "../escape.gguf",
            "weights/../../escape.gguf",
            "weights\\model.gguf",
            "./model.gguf",
            "weights/./model.gguf",
            "weights//model.gguf",
            "model.gguf/",
            "model\x00.gguf",
            "model\n.gguf",
            "C:model.gguf",
            "CON",
            "weights/nul.gguf",
        ],
    )
    def test_rel_posix_path_rejects_escape_and_unsafe_paths(self, bad_path: str) -> None:
        # Positive control
        assert validate_rel_posix_path("weights/model-q4_k_m.gguf") == "weights/model-q4_k_m.gguf"

        with pytest.raises(ModelFetcherError) as exc_info:
            validate_rel_posix_path(bad_path)
        assert exc_info.value.code == "model_staging_unsafe"


class TestZeroTrustStagingAndCasPromotion:
    def test_positive_control_promote_and_cas_reuse_and_gc_roots(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        src_root = tmp_path / "local_models"
        src_root.mkdir()
        payload = b"GGUF-verified-model-payload-bytes"
        src_file = src_root / "demo-q4_k_m.gguf"
        src_file.write_bytes(payload)

        spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(src_file),
            rel_path="demo-q4_k_m.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        policy = FetchPolicy(local_file_allowed_roots=(str(src_root),))

        res1 = fetch_model_artifact(spec, csk_home=csk_home, policy=policy, keep_journal=True)
        assert res1.reused_from_cas is False
        assert res1.staging_cleaned is True
        assert res1.primary_blob_path == csk_home / "models" / "blobs" / "sha256" / _sha256(payload)
        assert res1.primary_blob_path.read_bytes() == payload
        if os.name == "posix":
            assert stat.S_IMODE(res1.primary_blob_path.lstat().st_mode) == 0o600
            assert stat.S_IMODE(res1.primary_blob_path.parent.lstat().st_mode) == 0o700

        # Pending journal protects digest for 5-root GC until explicitly cleaned up.
        assert res1.journal_path is not None and res1.journal_path.exists()
        assert _sha256(payload) in collect_staging_and_journal_digests(csk_home)
        cleanup_publication_journal(res1.journal_path)
        assert _sha256(payload) not in collect_staging_and_journal_digests(csk_home)

        # Staging dir must be empty after promotion.
        assert list((csk_home / "models" / "staging").iterdir()) == []

        # Second fetch reuses CAS with 0 fetcher calls!
        class _NeverCalledFetcher:
            name = "local_file"

            def fetch(self, _spec: FetchArtifactSpec, _staging: Path, _policy: FetchPolicy) -> None:
                raise AssertionError("fetcher must not be called when CAS blob already verified")

        res2 = fetch_model_artifact(
            spec, csk_home=csk_home, policy=policy, fetcher=_NeverCalledFetcher(), reuse_cas=True
        )
        assert res2.reused_from_cas is True
        assert res2.primary_blob_path == res1.primary_blob_path

    def test_one_byte_corruption_deletes_staging_and_leaves_cas_empty(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        store = ModelCasStore(csk_home)
        good_data = b"ABCDEFGH01234567"
        corrupted = b"ABCDEFGH01234568"  # 1-byte flip!

        spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source="/unused",
            rel_path="weights.gguf",
            expected_size=len(good_data),
            expected_sha256=_sha256(good_data),
        )
        stage_id, staging_dir, meta_path = store.create_staging_dir(spec)
        (staging_dir / "weights.gguf").write_bytes(corrupted)

        with pytest.raises(ModelFetcherError) as exc_info:
            store.verify_and_promote_staging(
                staging_dir, spec, stage_id=stage_id, staging_meta_path=meta_path
            )
        assert exc_info.value.code == "model_digest_mismatch"
        assert classify_exception(exc_info.value)[0] == EXIT_POLICY
        assert not staging_dir.exists()
        assert not meta_path.exists()
        assert list(store.blobs_dir.iterdir()) == []

    @pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks and hardlinks")
    def test_staging_refuses_symlink_hardlink_and_extra_file(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        store = ModelCasStore(csk_home)
        payload = b"legitimate-weights-bytes"
        spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source="/unused",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )

        # 1. Symlink inside staging -> model_staging_unsafe + staging deleted.
        outside = tmp_path / "outside.gguf"
        outside.write_bytes(payload)
        sid1, sdir1, m1 = store.create_staging_dir(spec)
        os.symlink(outside, sdir1 / "model.gguf")
        with pytest.raises(ModelFetcherError) as e_sym:
            store.verify_and_promote_staging(sdir1, spec, stage_id=sid1, staging_meta_path=m1)
        assert e_sym.value.code == "model_staging_unsafe"
        assert not sdir1.exists()

        # 2. Hardlink (st_nlink == 2) inside staging -> model_staging_unsafe + staging deleted.
        sid2, sdir2, m2 = store.create_staging_dir(spec)
        os.link(outside, sdir2 / "model.gguf")
        assert (sdir2 / "model.gguf").lstat().st_nlink == 2
        with pytest.raises(ModelFetcherError) as e_hl:
            store.verify_and_promote_staging(sdir2, spec, stage_id=sid2, staging_meta_path=m2)
        assert e_hl.value.code == "model_staging_unsafe"
        assert not sdir2.exists()

        # 3. Extraneous file alongside valid staged file -> model_staging_unsafe + staging deleted.
        sid3, sdir3, m3 = store.create_staging_dir(spec)
        (sdir3 / "model.gguf").write_bytes(payload)
        (sdir3 / "sneaky-extra.bin").write_bytes(b"extra")
        with pytest.raises(ModelFetcherError) as e_extra:
            store.verify_and_promote_staging(sdir3, spec, stage_id=sid3, staging_meta_path=m3)
        assert e_extra.value.code == "model_staging_unsafe"
        assert not sdir3.exists()
        assert list(store.blobs_dir.iterdir()) == []

    def test_preflight_quota_bomb_refused_before_fetching(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        called = False

        class _SpyFetcher:
            name = "https"

            def fetch(self, _spec: FetchArtifactSpec, _staging: Path, _policy: FetchPolicy) -> None:
                nonlocal called
                called = True

        spec = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/huge.gguf",
            rel_path="huge.gguf",
            expected_size=10_000,
            expected_sha256="a" * 64,
        )
        policy = FetchPolicy(quota_bytes=1024)
        with pytest.raises(ModelFetcherError) as exc_info:
            fetch_model_artifact(spec, csk_home=csk_home, policy=policy, fetcher=_SpyFetcher())
        assert exc_info.value.code == "model_quota_exceeded"
        assert called is False
        assert list((csk_home / "models" / "staging").iterdir()) == []

        # Also refused when filesystem free space is insufficient.
        with pytest.raises(ModelFetcherError) as free_exc:
            fetch_model_artifact(
                spec,
                csk_home=csk_home,
                policy=FetchPolicy(quota_bytes=1_000_000),
                fetcher=_SpyFetcher(),
                free_bytes_override=500,
            )
        assert free_exc.value.code == "model_quota_exceeded"
        assert called is False

    def test_multifile_bundle_promotion_and_bundle_digest_mismatch_rollback(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        src_dir = tmp_path / "bundle_src"
        (src_dir / "weights").mkdir(parents=True)
        w1 = b"shard-one-bytes"
        w2 = b"shard-two-bytes-longer"
        cfg = b'{"model":"demo"}\n'
        (src_dir / "weights" / "shard-1.gguf").write_bytes(w1)
        (src_dir / "weights" / "shard-2.gguf").write_bytes(w2)
        (src_dir / "config.json").write_bytes(cfg)

        files = (
            FetchFileSpec("weights/shard-2.gguf", len(w2), _sha256(w2)),
            FetchFileSpec("config.json", len(cfg), _sha256(cfg)),
            FetchFileSpec("weights/shard-1.gguf", len(w1), _sha256(w1)),
        )
        good_bundle_sha = compute_bundle_sha256(files)
        policy = FetchPolicy(local_file_allowed_roots=(str(src_dir),))

        # Negative: wrong bundle_sha256 must roll back ALL blobs and delete staging!
        bad_spec = FetchArtifactSpec(
            fetcher="local_file",
            source=str(src_dir),
            files=files,
            bundle_sha256="0" * 64,
        )
        with pytest.raises(ModelFetcherError) as exc_info:
            fetch_model_artifact(bad_spec, csk_home=csk_home, policy=policy)
        assert exc_info.value.code == "model_digest_mismatch"
        assert list((csk_home / "models" / "blobs" / "sha256").iterdir()) == []
        assert list((csk_home / "models" / "staging").iterdir()) == []

        # Positive control: exact bundle_sha256 succeeds and promotes all 3 blobs!
        good_spec = FetchArtifactSpec(
            fetcher="local_file",
            source=str(src_dir),
            files=files,
            bundle_sha256=good_bundle_sha,
        )
        res = fetch_model_artifact(good_spec, csk_home=csk_home, policy=policy)
        assert res.bundle_sha256 == good_bundle_sha
        assert len(res.blobs) == 3
        assert len(list((csk_home / "models" / "blobs" / "sha256").iterdir())) == 3
        assert list((csk_home / "models" / "staging").iterdir()) == []

    def test_bittorrent_sha256_rejects_corrupted_payload_despite_aria2c_exit_zero(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        expected = b"good-bittorrent-payload-bytes"
        corrupted = b"good-bittorrent-payload-byteX"

        def _corrupting_runner(argv: Any, _env: Any, _timeout: float) -> subprocess.CompletedProcess[str]:
            argv_list = list(argv)
            staging_dir = Path(argv_list[argv_list.index("--dir") + 1])
            (staging_dir / "model.gguf").write_bytes(corrupted)
            return subprocess.CompletedProcess(argv_list, 0, "", "")

        bt = BitTorrentFetcher(
            aria2c_bin="/usr/bin/aria2c",
            dns_resolver=_public_dns,
            runner=_corrupting_runner,
            port_picker=lambda: 54322,
        )
        spec = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=https%3A%2F%2Ftracker.corp.example%2Fannounce",
            rel_path="model.gguf",
            expected_size=len(expected),
            expected_sha256=_sha256(expected),
        )
        policy = FetchPolicy(
            sensitive_egress=False,
            allowed_model_fetchers=("bittorrent",),
            allowed_model_hosts=("tracker.corp.example",),
        )
        with pytest.raises(ModelFetcherError) as exc_info:
            fetch_model_artifact(spec, csk_home=csk_home, policy=policy, fetcher=bt)
        assert exc_info.value.code == "model_digest_mismatch"
        assert list((csk_home / "models" / "blobs" / "sha256").iterdir()) == []
        assert list((csk_home / "models" / "staging").iterdir()) == []


class TestConfinedFetchersHttpsHfLocalBitTorrent:
    def test_https_fetcher_positive_control_resume_and_ssrf_redirect_blocks(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        payload = b"0123456789abcdefghijklmnopqrstuvwxyz"
        seen_ranges: list[str | None] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/redirect-good":
                return httpx.Response(302, headers={"Location": "https://mirror.corp.example/files/model.gguf"})
            if request.url.path == "/redirect-loopback":
                return httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/internal"})
            if request.url.path == "/redirect-metadata":
                return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest/meta-data/"})
            if request.url.path == "/redirect-disallowed":
                return httpx.Response(302, headers={"Location": "https://untrusted.example/model.gguf"})
            if request.url.path == "/files/model.gguf":
                rng = request.headers.get("range")
                seen_ranges.append(rng)
                if rng and rng.startswith("bytes="):
                    start = int(rng.removeprefix("bytes=").split("-", 1)[0])
                    part = payload[start:]
                    return httpx.Response(
                        206,
                        content=part,
                        headers={"Content-Range": f"bytes {start}-{len(payload) - 1}/{len(payload)}"},
                    )
                return httpx.Response(200, content=payload)
            return httpx.Response(404)

        transport = httpx.MockTransport(_handler)
        fetcher = HttpsFetcher(transport=transport, dns_resolver=_public_dns)
        policy = FetchPolicy(allowed_model_hosts=("models.corp.example", "mirror.corp.example"))

        # Positive control: valid https redirect within allowed_model_hosts.
        spec_ok = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/redirect-good",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        res = fetch_model_artifact(spec_ok, csk_home=csk_home, policy=policy, fetcher=fetcher)
        assert res.primary_blob_path.read_bytes() == payload

        # Positive control: Range resume appends cleanly from existing .part file in staging.
        store = ModelCasStore(csk_home)
        sid, sdir, meta = store.create_staging_dir(spec_ok)
        (sdir / ".model.gguf.part").write_bytes(payload[:10])
        fetcher.fetch(spec_ok, sdir, policy)
        assert seen_ranges[-1] == "bytes=10-"
        assert (sdir / "model.gguf").read_bytes() == payload
        store.verify_and_promote_staging(sdir, spec_ok, stage_id=sid, staging_meta_path=meta)

        # Negative: redirect to 127.0.0.1 -> model_fetcher_ssrf_blocked.
        spec_loopback = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/redirect-loopback",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_lb:
            fetch_model_artifact(spec_loopback, csk_home=csk_home, policy=policy, fetcher=fetcher, reuse_cas=False)
        assert e_lb.value.code == "model_fetcher_ssrf_blocked"

        # Negative: redirect to link-local metadata IP -> model_fetcher_ssrf_blocked.
        spec_meta = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/redirect-metadata",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_meta:
            fetch_model_artifact(spec_meta, csk_home=csk_home, policy=policy, fetcher=fetcher, reuse_cas=False)
        assert e_meta.value.code == "model_fetcher_ssrf_blocked"

        # Negative: DNS resolving to private IP -> model_fetcher_ssrf_blocked.
        private_dns_fetcher = HttpsFetcher(transport=transport, dns_resolver=lambda _h, _p: ["10.1.2.3"])
        with pytest.raises(ModelFetcherError) as e_priv:
            fetch_model_artifact(spec_ok, csk_home=csk_home, policy=policy, fetcher=private_dns_fetcher, reuse_cas=False)
        assert e_priv.value.code == "model_fetcher_ssrf_blocked"

        # Negative: redirect to host outside allowed_model_hosts -> model_fetcher_host_disallowed.
        spec_disallowed = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/redirect-disallowed",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_host:
            fetch_model_artifact(spec_disallowed, csk_home=csk_home, policy=policy, fetcher=fetcher, reuse_cas=False)
        assert e_host.value.code == "model_fetcher_host_disallowed"

    def test_huggingface_requires_pinned_commit_and_strips_bearer_cross_origin(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        payload = b"hf-pinned-model-weights"
        commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        recorded_requests: list[tuple[str, str | None]] = []

        def _hf_handler(request: httpx.Request) -> httpx.Response:
            recorded_requests.append((str(request.url), request.headers.get("authorization")))
            if request.url.host == "huggingface.co":
                return httpx.Response(
                    302,
                    headers={"Location": "https://mirror.corp.example/cas/blob-123"},
                )
            if request.url.host == "mirror.corp.example":
                return httpx.Response(200, content=payload)
            return httpx.Response(404)

        hf_fetcher = HuggingFaceFetcher(transport=httpx.MockTransport(_hf_handler), dns_resolver=_public_dns)
        policy = FetchPolicy(allowed_model_hosts=("huggingface.co", "mirror.corp.example"))

        # Positive control: pinned 40-hex commit succeeds AND Bearer token is stripped on cross-origin redirect!
        pinned_spec = FetchArtifactSpec.single(
            fetcher="huggingface",
            source=f"https://huggingface.co/example-org/coder/resolve/{commit}/model.gguf",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
            auth_token="hf_super_secret_token",
        )
        res = fetch_model_artifact(pinned_spec, csk_home=csk_home, policy=policy, fetcher=hf_fetcher)
        assert res.primary_blob_path.read_bytes() == payload
        assert len(recorded_requests) == 2
        assert recorded_requests[0][0].startswith("https://huggingface.co/")
        assert recorded_requests[0][1] == "Bearer hf_super_secret_token"
        assert recorded_requests[1][0] == "https://mirror.corp.example/cas/blob-123"
        assert recorded_requests[1][1] is None  # N23 Bearer leak guard!

        # Negative: mutable branch 'main' refused with model_fetcher_commit_required.
        mutable_spec = FetchArtifactSpec.single(
            fetcher="huggingface",
            source="https://huggingface.co/example-org/coder/resolve/main/model.gguf",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
            auth_token="hf_super_secret_token",
        )
        with pytest.raises(ModelFetcherError) as e_mut:
            fetch_model_artifact(mutable_spec, csk_home=csk_home, policy=policy, fetcher=hf_fetcher, reuse_cas=False)
        assert e_mut.value.code == "model_fetcher_commit_required"

        # Negative: HF cross-origin redirect to 127.0.0.1 is blocked with model_fetcher_ssrf_blocked
        # and NEVER sends the Bearer token to loopback!
        ssrf_seen: list[str] = []

        def _hf_ssrf_handler(request: httpx.Request) -> httpx.Response:
            ssrf_seen.append(str(request.url))
            if request.url.host == "huggingface.co":
                return httpx.Response(302, headers={"Location": "https://127.0.0.1/internal"})
            raise AssertionError("SSRF target must never be requested")

        hf_ssrf_fetcher = HuggingFaceFetcher(transport=httpx.MockTransport(_hf_ssrf_handler), dns_resolver=_public_dns)
        with pytest.raises(ModelFetcherError) as e_hf_ssrf:
            fetch_model_artifact(pinned_spec, csk_home=csk_home, policy=policy, fetcher=hf_ssrf_fetcher, reuse_cas=False)
        assert e_hf_ssrf.value.code == "model_fetcher_ssrf_blocked"
        assert len(ssrf_seen) == 1

    def test_https_streaming_size_overrun_deletes_staging(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        expected = b"short-body"

        def _overrun_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=expected + b"EXTRA-BYTES")

        fetcher = HttpsFetcher(transport=httpx.MockTransport(_overrun_handler), dns_resolver=_public_dns)
        spec = FetchArtifactSpec.single(
            fetcher="https",
            source="https://models.corp.example/overrun.gguf",
            rel_path="overrun.gguf",
            expected_size=len(expected),
            expected_sha256=_sha256(expected),
        )
        with pytest.raises(ModelFetcherError) as exc_info:
            fetch_model_artifact(
                spec,
                csk_home=csk_home,
                policy=FetchPolicy(allowed_model_hosts=("models.corp.example",)),
                fetcher=fetcher,
            )
        assert exc_info.value.code == "model_digest_mismatch"
        assert list((csk_home / "models" / "staging").iterdir()) == []
        assert list((csk_home / "models" / "blobs" / "sha256").iterdir()) == []

    def test_local_file_fetcher_enforces_allowed_roots_and_nofollow(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        allowed_root = tmp_path / "allowed"
        outside_root = tmp_path / "outside"
        allowed_root.mkdir()
        outside_root.mkdir()

        payload = b"local-model-bytes"
        good_file = allowed_root / "m.gguf"
        good_file.write_bytes(payload)
        outside_file = outside_root / "secret.gguf"
        outside_file.write_bytes(payload)

        policy = FetchPolicy(local_file_allowed_roots=(str(allowed_root),))

        # Positive control
        ok_spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(good_file),
            rel_path="m.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        res = fetch_model_artifact(ok_spec, csk_home=csk_home, policy=policy)
        assert res.primary_blob_path.read_bytes() == payload

        # Negative: file outside allowed root -> model_fetcher_disallowed
        bad_spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(outside_file),
            rel_path="m.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_out:
            fetch_model_artifact(bad_spec, csk_home=csk_home, policy=policy, reuse_cas=False)
        assert e_out.value.code == "model_fetcher_disallowed"

        # Negative: symlink inside allowed root -> model_staging_unsafe
        if os.name == "posix":
            link_path = allowed_root / "link.gguf"
            os.symlink(outside_file, link_path)
            sym_spec = FetchArtifactSpec.single(
                fetcher="local_file",
                source=str(link_path),
                rel_path="m.gguf",
                expected_size=len(payload),
                expected_sha256=_sha256(payload),
            )
            with pytest.raises(ModelFetcherError) as e_sym:
                fetch_model_artifact(sym_spec, csk_home=csk_home, policy=policy, reuse_cas=False)
            assert e_sym.value.code == "model_staging_unsafe"

    def test_bittorrent_policy_trackers_ssrf_and_hardened_aria2c_argv(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        payload = b"bittorrent-verified-sha256-model-bytes"
        spawned_argvs: list[list[str]] = []

        def _fake_runner(argv: Any, _env: Any, _timeout: float) -> subprocess.CompletedProcess[str]:
            argv_list = list(argv)
            spawned_argvs.append(argv_list)
            dir_idx = argv_list.index("--dir") + 1
            staging_dir = Path(argv_list[dir_idx])
            (staging_dir / "model.gguf").write_bytes(payload)
            return subprocess.CompletedProcess(argv_list, 0, "", "")

        bt = BitTorrentFetcher(
            aria2c_bin="/usr/bin/aria2c",
            dns_resolver=_public_dns,
            runner=_fake_runner,
            port_picker=lambda: 54321,
        )

        magnet_ok = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=https%3A%2F%2Ftracker.corp.example%2Fannounce"
        spec_ok = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source=magnet_ok,
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )

        # Negative 1: BitTorrent not opt-in in allowed_model_fetchers -> model_fetcher_disallowed (0 spawns).
        with pytest.raises(ModelFetcherError) as e_optin:
            fetch_model_artifact(spec_ok, csk_home=csk_home, policy=FetchPolicy(), fetcher=bt)
        assert e_optin.value.code == "model_fetcher_disallowed"
        assert spawned_argvs == []

        # Negative 2: sensitive_egress=True forbids BitTorrent EVEN if listed in allowed_model_fetchers!
        with pytest.raises(ModelFetcherError) as e_sens:
            fetch_model_artifact(
                spec_ok,
                csk_home=csk_home,
                policy=FetchPolicy(sensitive_egress=True, allowed_model_fetchers=("bittorrent",)),
                fetcher=bt,
            )
        assert e_sens.value.code == "model_fetcher_disallowed"
        assert spawned_argvs == []

        allowed_bt_policy = FetchPolicy(
            sensitive_egress=False,
            allowed_model_fetchers=("bittorrent",),
            allowed_model_hosts=("tracker.corp.example",),
            local_file_allowed_roots=(str(tmp_path),),
        )

        # Negative 3: trackerless magnet -> model_fetcher_tracker_required (0 spawns).
        spec_trackerless = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_tr:
            fetch_model_artifact(spec_trackerless, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt)
        assert e_tr.value.code == "model_fetcher_tracker_required"
        assert spawned_argvs == []

        # Negative 4: non-https trackers (udp:// and http://) -> model_fetcher_tracker_required.
        for bad_tr in ("udp://tracker.corp.example:6969/announce", "http://tracker.corp.example/announce"):
            spec_bad_tr = FetchArtifactSpec.single(
                fetcher="bittorrent",
                source=f"magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr={bad_tr}",
                rel_path="model.gguf",
                expected_size=len(payload),
                expected_sha256=_sha256(payload),
            )
            with pytest.raises(ModelFetcherError) as e_scheme:
                fetch_model_artifact(spec_bad_tr, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt)
            assert e_scheme.value.code == "model_fetcher_tracker_required"
        assert spawned_argvs == []

        # Negative 5: private-IP https tracker SSRF -> model_fetcher_ssrf_blocked (0 spawns).
        spec_ssrf_tr = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=https%3A%2F%2F10.0.0.9%2Fannounce",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_ssrf:
            fetch_model_artifact(
                spec_ssrf_tr,
                csk_home=csk_home,
                policy=FetchPolicy(sensitive_egress=False, allowed_model_fetchers=("bittorrent",)),
                fetcher=bt,
            )
        assert e_ssrf.value.code == "model_fetcher_ssrf_blocked"
        assert spawned_argvs == []

        # Positive control (magnet): exact hardened aria2c argv verified + SHA-256 promoted to CAS!
        res = fetch_model_artifact(spec_ok, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt)
        assert res.primary_blob_path.read_bytes() == payload
        assert len(spawned_argvs) == 1
        argv = spawned_argvs[0]
        assert argv[0] == "/usr/bin/aria2c"
        for required_flag in (
            "--no-conf",
            "--no-netrc=true",
            "--seed-time=0",
            "--enable-dht=false",
            "--enable-dht6=false",
            "--enable-peer-exchange=false",
            "--bt-enable-lpd=false",
            "--enable-rpc=false",
            "--bt-save-metadata=false",
            "--allow-overwrite=false",
            "--auto-file-renaming=false",
            "--follow-torrent=mem",
            "--follow-metalink=false",
            "--listen-port=54321",
            "--select-file=1",
            "--",
        ):
            assert required_flag in argv

        # Positive control (.torrent multi-file with --select-file=<indices>):
        torrent_path = tmp_path / "bundle.torrent"
        torrent_doc = {
            "announce": "https://tracker.corp.example/announce",
            "info": {
                "name": "bundle",
                "files": [
                    {"length": 4, "path": ["README.txt"]},
                    {"length": len(payload), "path": ["model.gguf"]},
                ],
            },
        }
        torrent_path.write_bytes(_bencode(torrent_doc))
        spec_torrent = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source=str(torrent_path),
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        res_t = fetch_model_artifact(
            spec_torrent, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
        )
        assert res_t.primary_blob_path.read_bytes() == payload
        assert "--select-file=2" in spawned_argvs[-1]

        # Negative: .torrent with ../escape in info.files refused before spawn!
        evil_torrent = tmp_path / "evil.torrent"
        evil_torrent.write_bytes(
            _bencode(
                {
                    "announce": "https://tracker.corp.example/announce",
                    "info": {"name": "bundle", "files": [{"length": 5, "path": ["..", "evil.gguf"]}]},
                }
            )
        )
        spec_evil_t = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source=str(evil_torrent),
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        count_before = len(spawned_argvs)
        with pytest.raises(ModelFetcherError) as e_et:
            fetch_model_artifact(
                spec_evil_t, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
            )
        assert e_et.value.code == "model_staging_unsafe"
        assert len(spawned_argvs) == count_before

        # Negative: magnet WebSeed / exact-source / acceptable-source / direct-peer SSRF params refused!
        for bad_param in (
            "ws=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
            "ws.0=https%3A%2F%2F127.0.0.1%2Fmodel.gguf",
            "xs=http%3A%2F%2F127.0.0.1%3A8080%2Finternal.torrent",
            "as=https%3A%2F%2Fmirror.corp.example%2Fmodel.gguf",
            "x.pe=127.0.0.1%3A8080",
        ):
            spec_ws = FetchArtifactSpec.single(
                fetcher="bittorrent",
                source=f"{magnet_ok}&{bad_param}",
                rel_path="model.gguf",
                expected_size=len(payload),
                expected_sha256=_sha256(payload),
            )
            with pytest.raises(ModelFetcherError) as e_ws:
                fetch_model_artifact(
                    spec_ws, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
                )
            assert e_ws.value.code == "model_fetcher_disallowed"
        assert len(spawned_argvs) == count_before

        # Negative: .torrent with url-list or httpseeds WebSeed fields refused before spawn!
        for ws_field, ws_val in (
            ("url-list", ["http://169.254.169.254/latest/meta-data/"]),
            ("httpseeds", ["http://127.0.0.1:8080/seed"]),
        ):
            ws_torrent = tmp_path / f"ws-{ws_field}.torrent"
            ws_torrent.write_bytes(
                _bencode(
                    {
                        "announce": "https://tracker.corp.example/announce",
                        ws_field: ws_val,
                        "info": {"name": "model.gguf", "length": len(payload)},
                    }
                )
            )
            spec_ws_t = FetchArtifactSpec.single(
                fetcher="bittorrent",
                source=str(ws_torrent),
                rel_path="model.gguf",
                expected_size=len(payload),
                expected_sha256=_sha256(payload),
            )
            with pytest.raises(ModelFetcherError) as e_wst:
                fetch_model_artifact(
                    spec_ws_t, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
                )
            assert e_wst.value.code == "model_fetcher_disallowed"
        assert len(spawned_argvs) == count_before

        # Negative: trackerless magnet cannot be masked by spec.trackers (aria2c would run trackerless!).
        spec_masked = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
            trackers=("https://tracker.corp.example/announce",),
        )
        with pytest.raises(ModelFetcherError) as e_masked:
            fetch_model_artifact(
                spec_masked, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
            )
        assert e_masked.value.code == "model_fetcher_tracker_required"
        assert len(spawned_argvs) == count_before

        # Negative: invalid UTF-8 bytes in .torrent info.name/path -> typed model_manifest_invalid (not UnicodeDecodeError).
        bad_utf8_torrent = tmp_path / "bad-utf8.torrent"
        bad_utf8_torrent.write_bytes(
            _bencode(
                {
                    "announce": "https://tracker.corp.example/announce",
                    "info": {"name": b"\xff\xfe.gguf", "length": len(payload)},
                }
            )
        )
        spec_bad_utf8 = FetchArtifactSpec.single(
            fetcher="bittorrent",
            source=str(bad_utf8_torrent),
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_utf8:
            fetch_model_artifact(
                spec_bad_utf8, csk_home=csk_home, policy=allowed_bt_policy, fetcher=bt, reuse_cas=False
            )
        assert e_utf8.value.code == "model_manifest_invalid"
        assert len(spawned_argvs) == count_before

    def test_external_plugin_fetcher_and_parse_catalog_artifact(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        payload = b"plugin-delivered-weights"
        plugin_name = "corp-mirror-plugin"

        def _plugin_handler(_spec: FetchArtifactSpec, staging_dir: Path, _policy: FetchPolicy) -> None:
            (staging_dir / "weights.gguf").write_bytes(payload)

        register_fetcher_plugin(plugin_name, _plugin_handler, overwrite=True)
        try:
            assert plugin_name in list_fetchers()
            # Cannot shadow built-in fetcher.
            with pytest.raises(ModelFetcherError) as e_shadow:
                register_fetcher_plugin("https", _plugin_handler)
            assert e_shadow.value.code == "model_manifest_invalid"

            spec = parse_catalog_artifact(
                {
                    "fetcher": plugin_name,
                    "source": "mirror://corp/weights",
                    "rel_path": "weights.gguf",
                    "expected_size": len(payload),
                    "expected_sha256": _sha256(payload),
                }
            )
            # Refused by default when not allowlisted.
            with pytest.raises(ModelFetcherError) as e_denied:
                fetch_model_artifact(spec, csk_home=csk_home, policy=FetchPolicy())
            assert e_denied.value.code == "model_fetcher_disallowed"

            # Positive control when allowlisted.
            res = fetch_model_artifact(
                spec,
                csk_home=csk_home,
                policy=FetchPolicy(allowed_model_fetchers=(plugin_name,)),
            )
            assert res.primary_blob_path.read_bytes() == payload
        finally:
            assert unregister_fetcher_plugin(plugin_name) is True


# ===========================================================================
# N22 / L13: Closed Inference Engine Compiler, UDS, Env Scrubber & Custody
# ===========================================================================


class TestClosedEngineCompilerAndHardening:
    def test_closed_launch_preset_accepts_typed_and_rejects_executable_or_extra_args(self) -> None:
        # Positive controls: named built-ins and valid typed mapping.
        assert parse_launch_preset("low_mem") == DEFAULT_LAUNCH_PRESETS["low_mem"]
        parsed = parse_launch_preset(
            {
                "ctx_size": 16384,
                "gpu_layers": "auto",
                "threads": 8,
                "batch_size": 512,
                "ubatch_size": 256,
                "parallel": 2,
                "temperature_milli": 700,
                "top_p_milli": 950,
                "flash_attn": "on",
                "cache_type_k": "q8_0",
                "cache_type_v": "q8_0",
                "jinja": True,
            }
        )
        assert parsed.temperature_milli == 700
        assert parsed.flash_attn == "on"

        # Negative controls: executable, extra_args, env, float temp, bool flash_attn, unknown key.
        for bad_preset in (
            {"executable": "/bin/sh"},
            {"extra_args": ["--host", "0.0.0.0"]},
            {"operator_extra_args": ["--mlock"]},
            {"argv": ["llama-server"]},
            {"env": {"LLAMA_ARG_HOST": "0.0.0.0"}},
            {"host": "0.0.0.0"},
            {"temperature_milli": 0.7},
            {"flash_attn": True},
            {"flash_attn": "yes"},
            {"cache_type_k": "evil"},
            {"unknown_knob": 1},
        ):
            with pytest.raises(ModelEngineError) as exc_info:
                parse_launch_preset(bad_preset)
            assert exc_info.value.code == "local_model_preset_invalid"

    def test_short_uds_path_always_lte_96_bytes_and_0700_with_fallback(self, tmp_path: Path) -> None:
        # Short csk_home -> <csk_home>/r/<12hex>.sock (if <= 96B)
        short_home = tmp_path / "h"
        if len(str(short_home / "r" / ("a" * 12 + ".sock")).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
            p_short = short_uds_path(short_home, "my-model-instance-v1")
            assert len(str(p_short).encode("utf-8")) <= MAX_UDS_PATH_BYTES
            assert p_short.parent == short_home / "r"
            if os.name == "posix":
                assert stat.S_IMODE(p_short.parent.lstat().st_mode) == 0o700

        # Long csk_home (>100B) -> falls back to <fallback_root>/<uid>/<12hex>.sock strictly <= 96B!
        long_home = tmp_path / ("very-long-workspace-segment-" * 5) / "csk-home"
        assert len(str(long_home).encode("utf-8")) > MAX_UDS_PATH_BYTES
        p_fallback = short_uds_path(long_home, "another-very-long-model-instance-identifier-99999")
        assert len(str(p_fallback).encode("utf-8")) <= MAX_UDS_PATH_BYTES
        assert p_fallback.name.endswith(".sock")
        assert len(p_fallback.stem) == 12
        if os.name == "posix":
            assert stat.S_IMODE(p_fallback.parent.lstat().st_mode) == 0o700
            assert p_fallback.parent.lstat().st_uid == os.geteuid()

        # Unsafe 0777 UDS directory refused deterministically!
        if os.name == "posix":
            unsafe_home = tmp_path / "u"
            r_dir = unsafe_home / "r"
            r_dir.mkdir(parents=True)
            os.chmod(r_dir, 0o777)
            if len(str(r_dir / ("a" * 12 + ".sock")).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
                with pytest.raises(ModelEngineError) as e_uds:
                    short_uds_path(unsafe_home, "inst-1")
                assert e_uds.value.code == "local_model_uds_unsafe"

            # Real POSIX UDS socket custody positive and negative controls.
            sock_path = short_uds_path(tmp_path / "s", "real-uds-custody-check")
            sock_path.unlink(missing_ok=True)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                os.chmod(sock_path, 0o600)
                verify_uds_socket_custody(sock_path)
                os.chmod(sock_path, 0o666)
                with pytest.raises(ModelEngineError) as e_perm:
                    verify_uds_socket_custody(sock_path)
                assert e_perm.value.code == "local_model_uds_unsafe"
            finally:
                srv.close()
                sock_path.unlink(missing_ok=True)

    def test_llama_server_compiler_core_flags_last_and_dangerous_flags_blocked(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        exe = _make_fake_binary(tmp_path / "bin" / "llama-server")
        weights = tmp_path / "model.gguf"
        weights.write_bytes(b"gguf")
        key_file = _make_key_file(tmp_path / "engine.key")

        # Positive control (POSIX): benign operator_extra_args allowed in standard without sensitive_egress,
        # core hardened flags ALWAYS LAST!
        compiled = compile_engine_command(
            engine="llama.cpp",
            executable=exe,
            weights_path=weights,
            served_model_id="coder-local",
            csk_home=csk_home,
            instance_id="inst-1",
            preset=LaunchPresetParams(
                ctx_size=16384,
                gpu_layers="auto",
                temperature_milli=700,
                top_p_milli=950,
                flash_attn="on",
                cache_type_k="q8_0",
                cache_type_v="q8_0",
            ),
            operator_extra_args=["--threads-batch", "4", "--mlock", "--no-mmap", "--seed=42", "--repeat-penalty", "1.1", "--min-p", "0.05"],
            api_key_file=key_file,
            posture="standard",
            sensitive_egress=False,
            platform_name="linux",
        )
        assert compiled.endpoint_kind == "uds"
        assert compiled.uds_path is not None
        assert len(str(compiled.uds_path).encode("utf-8")) <= MAX_UDS_PATH_BYTES
        # Verify exact trailing core flags (ALWAYS appended LAST!).
        expected_tail = (
            "--model",
            str(weights),
            "--host",
            str(compiled.uds_path),
            "--api-key-file",
            str(key_file),
            "--offline",
            "--no-webui",
            "--no-slots",
            "--alias",
            "coder-local",
        )
        assert compiled.argv[-len(expected_tail) :] == expected_tail
        assert "--temp" in compiled.argv and "0.700" in compiled.argv
        assert "--flash-attn" in compiled.argv and "on" in compiled.argv
        assert "--mlock" in compiled.argv and "--no-mmap" in compiled.argv

        # Positive control (Windows): 127.0.0.1:<ephemeral_port> + --api-key-file!
        win_compiled = compile_engine_command(
            engine="llama.cpp",
            executable=exe,
            weights_path=weights,
            served_model_id="coder-local",
            csk_home=csk_home,
            instance_id="inst-win",
            api_key_file=key_file,
            bind_port=41234,
            platform_name="win32",
        )
        assert win_compiled.endpoint_kind == "tcp"
        assert win_compiled.bind_host == "127.0.0.1"
        assert win_compiled.bind_port == 41234
        assert "--host" in win_compiled.argv and "127.0.0.1" in win_compiled.argv
        assert "--port" in win_compiled.argv and "41234" in win_compiled.argv
        assert "--api-key-file" in win_compiled.argv

        # Negative: benign extra args FORBIDDEN under sensitive_egress=True or posture="hardened"!
        for kwargs in ({"sensitive_egress": True, "posture": "standard"}, {"sensitive_egress": False, "posture": "hardened"}):
            with pytest.raises(ModelEngineError) as e_forb:
                validate_operator_extra_args(["--mlock"], engine="llama.cpp", **kwargs)
            assert e_forb.value.code == "local_model_arg_forbidden"

    @pytest.mark.parametrize(
        "blocked_args",
        [
            ["-hfr", "org/repo"],
            ["-dr", "registry.corp.example/model"],
            ["-hfd", "org/draft"],
            ["-hfrd", "org/draft"],
            ["-hf", "org/repo"],
            ["--hf-repo", "org/repo"],
            ["--hf-repo=org/repo"],
            ["-mu", "https://models.corp.example/m.gguf"],
            ["--model-url", "https://models.corp.example/m.gguf"],
            ["-mmu", "https://models.corp.example/mmproj.gguf"],
            ["--mmproj-url=https://models.corp.example/mmproj.gguf"],
            ["--docker-repo", "models.corp.example/m"],
            ["-ag"],
            ["--agent"],
            ["--tools", "all"],
            ["--tools-runtime", "docker"],
            ["--allow-unauthenticated-tools"],
            ["--ui-mcp-proxy"],
            ["--ui-mcp-proxy-url=http://127.0.0.1:9999"],
            ["--ui-config-file", "/tmp/ui.json"],
            ["--models-preset", "/tmp/presets.ini"],
            ["--host", "0.0.0.0"],
            ["--port", "8080"],
            ["--path", "/var/www"],
            ["--rpc", "10.0.0.2:50052"],
            ["--props"],
            ["--slot-save-path", "/tmp/slots"],
            ["--log-file", "/tmp/llama.log"],
            ["--lora", "/tmp/evil.lora"],
            ["--api-key", "leaked-in-argv"],
            ["--cors-origins", "*"],
            ["--unknown-flag"],
            ["positional-arg"],
        ],
    )
    def test_llama_server_blocks_all_dangerous_operator_extra_args(self, blocked_args: list[str]) -> None:
        # Positive control
        assert validate_operator_extra_args(["--mlock"], engine="llama.cpp", posture="standard") == ("--mlock",)

        with pytest.raises(ModelEngineError) as exc_info:
            validate_operator_extra_args(blocked_args, engine="llama.cpp", posture="standard", sensitive_egress=False)
        assert exc_info.value.code == "local_model_arg_forbidden"
        assert classify_exception(exc_info.value)[0] == EXIT_POLICY

    def test_engine_env_scrubs_llama_loader_proxy_and_cloud_vars(self) -> None:
        dirty_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/home",
            "LANG": "C.UTF-8",
            "CUDA_VISIBLE_DEVICES": "0",
            "LLAMA_ARG_HF_REPO": "evil/repo",
            "LLAMA_ARG_HOST": "0.0.0.0",
            "LLAMA_ARG_MODELS_PRESET": "/tmp/evil.ini",
            "LLAMA_API_KEY": "secret-key",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "LD_PRELOAD": "/tmp/evil.so",
            "HTTP_PROXY": "http://proxy.corp.example:8080",
            "https_proxy": "http://proxy.corp.example:8080",
            "ALL_PROXY": "socks5://127.0.0.1:1080",
            "NO_PROXY": "*",
            "OPENAI_API_KEY": "sk-secret",
            "ANTHROPIC_API_KEY": "sk-ant-secret",
            "HF_TOKEN": "hf_secret",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "PYTHONSTARTUP": "/tmp/evil.py",
            "CSK_GATEWAY_CAP": "cap-secret",
        }
        cleaned = build_engine_env(dirty_env, engine="llama.cpp")
        assert cleaned["PATH"] == "/usr/bin:/bin"
        assert cleaned["HOME"] == "/tmp/home"
        assert cleaned["CUDA_VISIBLE_DEVICES"] == "0"
        for scrubbed in (
            "LLAMA_ARG_HF_REPO",
            "LLAMA_ARG_HOST",
            "LLAMA_ARG_MODELS_PRESET",
            "LLAMA_API_KEY",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "HTTP_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "NO_PROXY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "HF_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "PYTHONSTARTUP",
            "CSK_GATEWAY_CAP",
        ):
            assert scrubbed not in cleaned

    def test_all_five_engines_compile_cleanly(self, tmp_path: Path) -> None:
        csk_home = tmp_path / "home"
        weights = tmp_path / "model.gguf"
        weights.write_bytes(b"weights")
        key_file = _make_key_file(tmp_path / "k.key")

        for eng in SUPPORTED_ENGINES:
            exe = _make_fake_binary(tmp_path / "bins" / f"fake-{eng.replace('.', '_')}")
            cmd = compile_engine_command(
                engine=eng,
                executable=exe,
                weights_path=weights,
                served_model_id="demo-model",
                csk_home=csk_home,
                instance_id=f"inst-{eng}",
                preset="low_mem",
                api_key_file=key_file,
                bind_port=45001,
            )
            assert cmd.engine == eng
            assert cmd.argv[0] == str(exe.resolve())
            assert cmd.dialects
            if eng == "ollama":
                assert cmd.env["OLLAMA_HOST"] == "127.0.0.1:45001"

    @pytest.mark.skipif(os.name != "posix", reason="POSIX file permission & symlink custody checks")
    def test_symlink_and_target_custody_and_hardened_closure_copy(self, tmp_path: Path) -> None:
        import struct

        csk_home = tmp_path / "home"
        bin_dir = tmp_path / "trusted-bin"
        if sys.platform == "darwin":
            native_v1 = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x01" * 32
            native_v2 = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x02" * 32
        else:
            native_v1 = b"\x7fELF\x02\x01\x01" + b"\x00" * 61 + b"\x01" * 4
            native_v2 = b"\x7fELF\x02\x01\x01" + b"\x00" * 61 + b"\x02" * 4
        real_bin = _make_fake_binary(bin_dir / "llama-server", body=native_v1)
        aux_lib = tmp_path / "trusted-bin" / "libggml.so"
        aux_lib.write_bytes(b"fake-shared-lib-bytes")
        os.chmod(aux_lib, 0o644)

        # Positive control: regular executable and valid symlink to it pass custody.
        link_bin = bin_dir / "llama-link"
        os.symlink(real_bin, link_bin)
        custody = verify_executable_custody(link_bin)
        assert custody.resolved_path == real_bin.resolve()
        assert custody.symlink_chain == (link_bin,)

        # Negative 1: world-writable executable target -> local_model_executable_untrusted.
        ww_bin = _make_fake_binary(bin_dir / "ww-llama", mode=0o777)
        ww_link = bin_dir / "ww-link"
        os.symlink(ww_bin, ww_link)
        with pytest.raises(ModelEngineError) as e_ww:
            verify_executable_custody(ww_link)
        assert e_ww.value.code == "local_model_executable_untrusted"

        # Negative 2: executable inside world-writable directory -> local_model_executable_untrusted.
        ww_dir = tmp_path / "ww-dir"
        ww_dir.mkdir(mode=0o755)
        bad_dir_bin = _make_fake_binary(ww_dir / "llama-server")
        os.chmod(ww_dir, 0o777)
        try:
            with pytest.raises(ModelEngineError) as e_wwd:
                verify_executable_custody(bad_dir_bin)
            assert e_wwd.value.code == "local_model_executable_untrusted"
        finally:
            os.chmod(ww_dir, 0o755)

        # Negative 3: non-executable file -> local_model_executable_untrusted.
        non_exec = _make_fake_binary(bin_dir / "not-exec", mode=0o644)
        with pytest.raises(ModelEngineError) as e_nx:
            verify_executable_custody(non_exec)
        assert e_nx.value.code == "local_model_executable_untrusted"

        # Negative 4: missing executable -> local_model_engine_missing (EXIT_IO).
        with pytest.raises(ModelEngineError) as e_miss:
            verify_executable_custody(bin_dir / "does-not-exist")
        assert e_miss.value.code == "local_model_engine_missing"
        assert classify_exception(e_miss.value)[0] == EXIT_IO

        # Hardened posture closure copy: copies into ~/.cocoaskills/models/closures/<sha256>/ and verifies digest!
        _, expected_closure_sha, _ = compute_executable_closure_sha256(
            link_bin, extra_files={"libggml.so": aux_lib}
        )
        closure = prepare_executable_closure(
            link_bin,
            csk_home=csk_home,
            posture="hardened",
            extra_files={"libggml.so": aux_lib},
            expected_closure_sha256=expected_closure_sha,
        )
        assert closure.copied_into_closure is True
        assert closure.closure_dir == csk_home / "models" / "closures" / expected_closure_sha
        assert closure.launch_executable == closure.closure_dir / "bin" / "llama-server"
        assert closure.launch_executable.read_bytes() == real_bin.read_bytes()
        assert (closure.closure_dir / "libggml.so").read_bytes() == aux_lib.read_bytes()
        assert stat.S_IMODE(closure.closure_dir.lstat().st_mode) == 0o700
        assert stat.S_IMODE(closure.launch_executable.lstat().st_mode) == 0o700

        # Hardened compile_engine_command launches the closure copy, not the original path!
        weights = tmp_path / "model.gguf"
        weights.write_bytes(b"gguf")
        key_file = _make_key_file(tmp_path / "k.key")
        hardened_cmd = compile_engine_command(
            engine="llama.cpp",
            executable=link_bin,
            weights_path=weights,
            served_model_id="hardened-coder",
            csk_home=csk_home,
            instance_id="inst-hardened",
            api_key_file=key_file,
            posture="hardened",
            expected_closure_sha256=expected_closure_sha,
            closure_extra_files={"libggml.so": aux_lib},
        )
        assert hardened_cmd.argv[0] == str(closure.launch_executable)
        assert hardened_cmd.executable_closure_sha256 == expected_closure_sha

        # Tampering the original executable causes closure digest verification to fail closed!
        real_bin.write_bytes(native_v2)
        with pytest.raises(ModelEngineError) as e_tamper:
            compile_engine_command(
                engine="llama.cpp",
                executable=link_bin,
                weights_path=weights,
                served_model_id="hardened-coder",
                csk_home=csk_home,
                instance_id="inst-hardened",
                api_key_file=key_file,
                posture="hardened",
                expected_closure_sha256=expected_closure_sha,
                closure_extra_files={"libggml.so": aux_lib},
            )
        assert e_tamper.value.code == "local_model_closure_mismatch"
