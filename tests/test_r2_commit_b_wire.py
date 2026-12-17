"""Regression tests for Commit B wire parity & LocalFileFetcher root O_NOFOLLOW hardening.

Covers:
- LocalFileFetcher allowed-root leaf lstat + O_NOFOLLOW confinement (including live Linux
  root-symlink refusal PoCs and Windows reparse-point root refusal).
- Exact curator-model-bundle-sha256/2 wire parity (NFC enforcement, 1 <= bytes <= 2^53 - 1,
  C0 control char refusal, duplicate rel_path refusal, and canonical "sha256:<hex64>" output).
- Exact curator-gateway-template/2 digest validation (C0 control char & non-object refusal with
  CatalogError) and canonical curator-catalog/2 manifest parsing ("type": "curator-catalog/2",
  "catalog_id", integer model specs).
- LocalModelProfile.from_dict() fail-closed unknown key refusal, v1/v2 field mapping,
  default "openai_chat" dialect, and canonical "sha256:<hex64>" bundle digest handling.
- Recursive zero-float JSON checks across gateway_keychain, gateway_auth, model_hardware,
  gateway_sidecar, catalog, model_fetchers, and local_models + RFC 8785 JCS number formatting.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
import hashlib
import json
import math
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from platform_paths_support import absolute

from csk import (
    catalog,
    config,
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    local_models,
    model_fetchers,
    model_hardware,
)

_POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX symlink / O_NOFOLLOW test")
_GIB = 1024 * 1024 * 1024
_MAX_SAFE_INT = (1 << 53) - 1


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assert_no_floats(value: Any, *, path: str = "$") -> None:
    assert not isinstance(value, float), f"JSON float forbidden at {path}: {value!r}"
    if isinstance(value, dict):
        for k, v in value.items():
            _assert_no_floats(v, path=f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_no_floats(item, path=f"{path}[{idx}]")


def _sample_gateway_dict() -> dict[str, Any]:
    return {
        "url": "https://gateway.corp.example",
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example/oauth2/default",
            "client_id": "csk-gateway-cli",
            "device_authorization_endpoint": "https://idp.corp.example/oauth2/device",
            "token_endpoint": "https://idp.corp.example/oauth2/token",
        },
        "provider_prefixes": {
            "anthropic": "/v1/anthropic",
            "openai": "/v1/openai",
        },
        "health_probe": {
            "path": "/health",
            "field": "zone",
            "expected_zone": "restricted",
            "timeout_seconds": 10,
        },
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "zone_header": "X-Corp-Zone",
            "zone_value": "restricted",
            "require_zone_echo": True,
            "run_allowed_hosts": ["git.corp.example"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
        },
    }


# ---------------------------------------------------------------------------
# 1. LocalFileFetcher Root Leaf lstat + O_NOFOLLOW (Live Linux PoCs)
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_live_posix_local_file_fetcher_refuses_symlinked_allowed_root_leaf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    csk_home = tmp_path / "home"
    real_root = tmp_path / "real_root"
    outside_dir = tmp_path / "outside_secret"
    real_root.mkdir()
    outside_dir.mkdir()

    payload = b"legit-local-weights-payload"
    good_file = real_root / "model.gguf"
    good_file.write_bytes(payload)
    secret_file = outside_dir / "secret.gguf"
    secret_file.write_bytes(payload)

    # Positive control: real directory root leaf succeeds end-to-end.
    ok_policy = model_fetchers.FetchPolicy(local_file_allowed_roots=(str(real_root),))
    ok_spec = model_fetchers.FetchArtifactSpec.single(
        fetcher="local_file",
        source=str(good_file),
        rel_path="model.gguf",
        expected_size=len(payload),
        expected_sha256=_sha256(payload),
    )
    res = model_fetchers.fetch_model_artifact(ok_spec, csk_home=csk_home, policy=ok_policy, reuse_cas=False)
    assert res.primary_blob_path.read_bytes() == payload
    assert res.bundle_sha256.startswith("sha256:") and len(res.bundle_sha256) == 71

    # Negative PoC 1: configured allowed root leaf is a symlink -> outside_dir;
    # fetching through the symlink path MUST be refused with model_staging_unsafe.
    root_symlink = tmp_path / "root_link"
    os.symlink(outside_dir, root_symlink)
    sym_policy = model_fetchers.FetchPolicy(local_file_allowed_roots=(str(root_symlink),))
    sym_spec = model_fetchers.FetchArtifactSpec.single(
        fetcher="local_file",
        source=str(root_symlink / "secret.gguf"),
        rel_path="model.gguf",
        expected_size=len(payload),
        expected_sha256=_sha256(payload),
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_sym_via_link:
        model_fetchers.fetch_model_artifact(sym_spec, csk_home=csk_home, policy=sym_policy, reuse_cas=False)
    assert exc_sym_via_link.value.code == "model_staging_unsafe"

    # Negative PoC 2: candidate targets resolved outside_dir directly while root is symlink;
    # MUST NOT follow root_symlink.resolve() to admit outside_dir!
    direct_outside_spec = model_fetchers.FetchArtifactSpec.single(
        fetcher="local_file",
        source=str(secret_file),
        rel_path="model.gguf",
        expected_size=len(payload),
        expected_sha256=_sha256(payload),
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_sym_resolved:
        model_fetchers.fetch_model_artifact(direct_outside_spec, csk_home=csk_home, policy=sym_policy, reuse_cas=False)
    assert exc_sym_resolved.value.code == "model_staging_unsafe"

    # Negative PoC 3: ANY configured root leaf in the list being a symlink is refused even
    # if an earlier root would have matched the candidate.
    mixed_policy = model_fetchers.FetchPolicy(
        local_file_allowed_roots=(str(real_root), str(root_symlink)),
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_mixed:
        model_fetchers.fetch_model_artifact(ok_spec, csk_home=csk_home, policy=mixed_policy, reuse_cas=False)
    assert exc_mixed.value.code == "model_staging_unsafe"

    # Negative PoC 4: broken/dangling symlink as configured allowed root leaf is refused.
    dangling_root = tmp_path / "dangling_root"
    os.symlink(tmp_path / "does_not_exist", dangling_root)
    dangling_policy = model_fetchers.FetchPolicy(local_file_allowed_roots=(str(dangling_root),))
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_dangling:
        model_fetchers.fetch_model_artifact(ok_spec, csk_home=csk_home, policy=dangling_policy, reuse_cas=False)
    assert exc_dangling.value.code == "model_staging_unsafe"

    # Negative PoC 5: live kernel O_NOFOLLOW TOCTOU guard — swap root dir to symlink
    # AFTER _match_allowed_root returns and BEFORE os.open(root_path, ...) runs!
    toctou_root = tmp_path / "toctou_root"
    toctou_root.mkdir()
    (toctou_root / "model.gguf").write_bytes(payload)
    orig_match = model_fetchers.LocalFileFetcher._match_allowed_root

    def _swap_root_after_match(
        candidate: Path | str, allowed_roots: Any
    ) -> tuple[Path, tuple[str, ...]]:
        matched_root, parts = orig_match(candidate, allowed_roots)
        if matched_root == toctou_root and not toctou_root.is_symlink():
            (toctou_root / "model.gguf").unlink()
            toctou_root.rmdir()
            os.symlink(outside_dir, toctou_root)
        return matched_root, parts

    monkeypatch.setattr(
        model_fetchers.LocalFileFetcher,
        "_match_allowed_root",
        classmethod(lambda _cls, c, r: _swap_root_after_match(c, r)),
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_toctou:
        model_fetchers.LocalFileFetcher.open_confined_path(
            toctou_root / "secret.gguf",
            (str(toctou_root),),
        )
    assert exc_toctou.value.code == "model_staging_unsafe"


def test_local_file_fetcher_refuses_windows_reparse_point_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "win_root"
    root.mkdir()
    target = root / "model.gguf"
    target.write_bytes(b"weights")

    orig_lstat = Path.lstat

    def _fake_lstat(self: Path) -> Any:
        st = orig_lstat(self)
        if self == root:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_reparse_tag=0xA0000003,  # IO_REPARSE_TAG_MOUNT_POINT
            )
        return st

    monkeypatch.setattr(Path, "lstat", _fake_lstat)
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_rp:
        model_fetchers.LocalFileFetcher.open_confined_path(target, (str(root),))
    assert exc_rp.value.code == "model_staging_unsafe"


# ---------------------------------------------------------------------------
# 2. curator-model-bundle-sha256/2 Exact Wire Parity & 4 Negative Vectors
# ---------------------------------------------------------------------------


def test_bundle_sha256_wire_parity_and_all_four_negative_vectors(tmp_path: Path) -> None:
    # Positive controls: NFC Unicode path, boundary safe sizes 1 and 2^53 - 1,
    # permutation invariance, and canonical "sha256:<hex64>" tagged output.
    f1 = model_fetchers.FetchFileSpec("config.json", 1, "1" * 64)
    f2 = model_fetchers.FetchFileSpec("weights/vocab-\u00e9.json", _MAX_SAFE_INT, "2" * 64)
    d_fwd = model_fetchers.compute_bundle_sha256([f1, f2])
    d_rev = model_fetchers.compute_bundle_sha256([f2, f1])
    d_dict = model_fetchers.compute_bundle_sha256(
        [
            {"rel_path": "weights/vocab-\u00e9.json", "bytes": _MAX_SAFE_INT, "sha256": "2" * 64},
            {"rel_path": "config.json", "bytes": 1, "sha256": "1" * 64},
        ]
    )
    assert d_fwd == d_rev == d_dict
    assert d_fwd.startswith("sha256:") and len(d_fwd) == 71

    expected_jcs = (
        '[{"bytes":1,"rel_path":"config.json","sha256":"' + ("1" * 64) + '"},'
        '{"bytes":' + str(_MAX_SAFE_INT) + ',"rel_path":"weights/vocab-\u00e9.json","sha256":"' + ("2" * 64) + '"}]'
    ).encode("utf-8")
    expected = "sha256:" + hashlib.sha256(b"curator-model-bundle-sha256/2\x00" + expected_jcs).hexdigest()
    assert d_fwd == expected

    # FetchArtifactSpec accepts both tagged "sha256:<hex64>" and legacy bare "<hex64>"
    # and normalizes to canonical "sha256:<hex64>".
    spec_tagged = model_fetchers.FetchArtifactSpec(
        fetcher="local_file",
        source=str(tmp_path),
        files=(f1, f2),
        bundle_sha256=d_fwd,
    )
    spec_bare = model_fetchers.FetchArtifactSpec(
        fetcher="local_file",
        source=str(tmp_path),
        files=(f1, f2),
        bundle_sha256=d_fwd.removeprefix("sha256:"),
    )
    assert spec_tagged.bundle_sha256 == d_fwd
    assert spec_bare.bundle_sha256 == d_fwd

    # Negative Vector 1: NFD non-NFC Unicode rel_path refused.
    nfd_path = "weights/vocab-e\u0301.json"
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_nfd_path:
        model_fetchers.validate_rel_posix_path(nfd_path)
    assert exc_nfd_path.value.code == "model_staging_unsafe"
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_nfd_bundle:
        model_fetchers.compute_bundle_sha256([(nfd_path, 10, "a" * 64)])
    assert exc_nfd_bundle.value.code == "model_manifest_invalid"

    # Negative Vector 2: zero, negative, oversized (> 2^53 - 1), bool, or float bytes refused.
    for bad_size in (0, -1, _MAX_SAFE_INT + 1, True, 1.0):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_sz:
            model_fetchers.compute_bundle_sha256([("model.gguf", bad_size, "a" * 64)])  # type: ignore[list-item]
        assert exc_sz.value.code == "model_manifest_invalid", bad_size
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_spec_sz:
            model_fetchers.FetchFileSpec("model.gguf", bad_size, "a" * 64)  # type: ignore[arg-type]
        assert exc_spec_sz.value.code == "model_manifest_invalid", bad_size

    # Negative Vector 3: C0 control chars & surrogates in rel_path or sha256 refused.
    for bad_ctrl in ("a\x00b.gguf", "a\x01b.gguf", "a\tb.gguf", "a\nb.gguf", "a\rb.gguf", "a\x1fb.gguf", "a\x7fb.gguf", "a\ud800b.gguf"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_ctrl:
            model_fetchers.compute_bundle_sha256([(bad_ctrl, 8, "a" * 64)])
        assert exc_ctrl.value.code == "model_manifest_invalid", repr(bad_ctrl)

    for bad_sha in ("\n" + ("a" * 64), ("a" * 64) + "\r", "\x00" + ("a" * 64), ("a" * 64) + "\t"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_sha_ctrl:
            model_fetchers.compute_bundle_sha256([("model.gguf", 8, bad_sha)])
        assert exc_sha_ctrl.value.code == "model_manifest_invalid", repr(bad_sha)

    # Negative Vector 4: duplicate rel_path refused.
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_dup:
        model_fetchers.compute_bundle_sha256(
            [("model.gguf", 8, "a" * 64), ("model.gguf", 8, "b" * 64)]
        )
    assert exc_dup.value.code == "model_manifest_invalid"


# ---------------------------------------------------------------------------
# 3. catalog.py: Template Digest C0/Non-Object Refusal & Canonical curator-catalog/2
# ---------------------------------------------------------------------------


def test_compute_gateway_template_digest_rejects_non_object_and_c0_controls() -> None:
    # Positive control: clean object yields exact domain-separated sha256:<hex64>.
    clean = {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}
    digest = catalog.compute_gateway_template_digest(clean)
    expected = (
        "sha256:"
        + hashlib.sha256(
            b'curator-gateway-template/2\x00{"auth":{"mode":"none"},"url":"https://gateway.corp.example"}'
        ).hexdigest()
    )
    assert digest == expected

    # Negative controls: non-object inputs raise CatalogError (never TypeError/ValueError).
    for non_obj in (["not", "an", "object"], "string", 123, None, True):
        with pytest.raises(catalog.CatalogError) as exc_nonobj:
            catalog.compute_gateway_template_digest(non_obj)  # type: ignore[arg-type]
        assert exc_nonobj.value.code == "catalog_gateway_template_invalid", non_obj

    # Negative controls: C0 control chars, DEL, lone surrogates, or non-finite floats raise CatalogError.
    for bad_obj in (
        {"url": "https://gateway.corp.example\x00"},
        {"url": "https://gateway.corp.example\n"},
        {"url": "https://gateway.corp.example\x1f"},
        {"nested": {"k": "ok\tbad"}},
        {"nested": ["fine", "bad\rval"]},
        {"bad\x07key": "val"},
        {"url": "https://gateway.corp.example\x7f"},
        {"url": "https://gateway.corp.example\ud800"},
        {"timeout": float("nan")},
    ):
        with pytest.raises(catalog.CatalogError) as exc_ctrl:
            catalog.compute_gateway_template_digest(bad_obj)
        assert exc_ctrl.value.code == "catalog_gateway_template_invalid", bad_obj


def test_parse_catalog_manifest_canonical_curator_catalog_v2_and_zero_floats() -> None:
    # Positive control: canonical curator-catalog/2 document strictly matching schema keys.
    canonical_v2: dict[str, Any] = {
        "type": "curator-catalog/2",
        "schema_version": 2,
        "catalog_id": "corp-curated",
        "gateway_templates": {
            "corp-gw": {
                "display_name": "Corporate Gateway",
                "upstream_base_url": "https://gateway.corp.example",
                "issuer": "https://idp.corp.example/oauth2/default",
                "client_id": "csk-gateway-cli",
                "provider_prefixes": {
                    "anthropic": "/v1/anthropic",
                    "openai": "/v1/openai",
                },
                "connect_broker_url": "https://connect-broker.corp.example",
                "connect_login_allowed_hosts": ["idp.corp.example"],
                "connect_run_allowed_hosts": ["git.corp.example"],
            },
        },
        "models": {
            "coder-7b": {
                "display_name": "Coder 7B",
                "family": "qwen2.5",
                "supported_engines": ["llama.cpp"],
                "dialects": ["openai_responses", "openai_chat", "anthropic"],
                "artifacts": {
                    "q4_k_m": {
                        "format": "gguf",
                        "min_hardware": {"memory_gb": 8, "accelerator": ["metal", "cuda", "cpu"]},
                        "recommended_hardware": {"memory_gb": 16},
                        "files": [
                            {
                                "rel_path": "coder-7b.gguf",
                                "bytes": 4096,
                                "sha256": "a" * 64,
                            }
                        ],
                        "sources": [
                            {
                                "fetcher": "https",
                                "url": "https://models.corp.example/coder-7b.gguf",
                            }
                        ],
                        "launch_presets": {
                            "balanced": {
                                "ctx_size": 16384,
                                "temperature_milli": 200,
                                "flash_attn": "on",
                                "min_memory_gb": 8,
                            }
                        },
                    }
                },
            }
        },
    }
    manifest = catalog.parse_catalog_manifest(canonical_v2, catalog_name="fallback-name")
    assert manifest.schema == "curator-catalog/2"
    assert manifest.schema_version == 2
    assert manifest.catalog_id == "corp-curated"
    model = manifest.models["coder-7b"]
    assert model.display_name == "Coder 7B"
    assert model.family == "qwen2.5"
    assert model.engines == ("llama.cpp",)
    assert "q4_k_m" in model.quants

    manifest_dict = manifest.to_dict()
    assert manifest_dict["type"] == "curator-catalog/2"
    assert manifest_dict["schema"] == "curator-catalog/2"
    _assert_no_floats(manifest_dict)
    _assert_no_floats(json.loads(json.dumps(manifest_dict)))

    # Negative controls: bad type, legacy top-level keys, mismatched schema_version,
    # unknown top-level key, and JSON floats in model specs fail closed.
    bad_variants: list[dict[str, Any]] = [
        {**canonical_v2, "type": "curator-catalog/1"},
        {**canonical_v2, "id": "different-id"},
        {**canonical_v2, "title": "Legacy Title Forbidden In v2"},
        {**canonical_v2, "schema_version": 1},
        {**canonical_v2, "schema_version": 2.0},
        {**canonical_v2, "unknown_top_key": True},
        {
            **canonical_v2,
            "models": {
                "coder-7b": {
                    **canonical_v2["models"]["coder-7b"],
                    "artifacts": {
                        "q4_k_m": {
                            **canonical_v2["models"]["coder-7b"]["artifacts"]["q4_k_m"],
                            "min_hardware": {"memory_gb": 8.5},
                        }
                    },
                },
            },
        },
        {
            **canonical_v2,
            "models": {
                "coder-7b": {
                    **canonical_v2["models"]["coder-7b"],
                    "artifacts": {
                        "q4_k_m": {
                            **canonical_v2["models"]["coder-7b"]["artifacts"]["q4_k_m"],
                            "recommended_hardware": {"memory_gb": 16.0},
                        }
                    },
                },
            },
        },
    ]
    for bad_doc in bad_variants:
        with pytest.raises(catalog.CatalogError) as exc_bad:
            catalog.parse_catalog_manifest(bad_doc, catalog_name="corp")
        assert exc_bad.value.code == "catalog_manifest_invalid", bad_doc


# ---------------------------------------------------------------------------
# 4. local_models.py: Fail-Closed Unknown Keys, v2 Mapping, openai_chat & Tagged Bundle
# ---------------------------------------------------------------------------


def test_local_model_profile_unknown_keys_v2_mapping_default_dialect_and_bundle_sha(
    tmp_path: Path,
) -> None:
    weights = tmp_path / "m.gguf"
    weights.write_bytes(b"weights-bytes")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name == "posix":
        exe.chmod(0o755)

    raw_hex = "ab" * 32
    tagged = f"sha256:{raw_hex}"

    # Positive control 1: omitted dialects defaults to openai_chat (not openai_completions),
    # and v2 fields map cleanly while normalizing bundle_sha256 to "sha256:<hex64>".
    prof_v2 = local_models.LocalModelProfile.from_dict(
        "coder-v2",
        {
            "engine": "llama.cpp",
            "lifecycle": "managed_shared",
            "weights_path": str(weights),
            "executable": str(exe),
            "bundle_sha256": raw_hex,
            "quantization": "q4_k_m",
            "launch_preset": "medium_ctx",
            "launch_params": {"ctx_size": 8192, "temperature_milli": 200},
            "extra_args": ["--threads", "4"],
            "model_id": "served-coder",
        },
    )
    assert "openai_chat" in prof_v2.dialects
    assert "openai_completions" not in prof_v2.dialects
    assert prof_v2.dialects == local_models.DEFAULT_DIALECTS
    assert prof_v2.quant == "q4_k_m"
    assert prof_v2.preset == "medium_ctx"
    assert prof_v2.runtime_params == {"ctx_size": 8192, "temperature_milli": 200}
    assert prof_v2.operator_extra_args == ("--threads", "4")
    assert prof_v2.served_model_id == "served-coder"
    assert prof_v2.bundle_sha256 == tagged
    assert raw_hex in prof_v2.all_referenced_digests()

    # Round-trip save -> load preserves tagged bundle_sha256 and zero floats.
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    local_models.save_user_local_models(home, {"coder-v2": prof_v2})
    reloaded = local_models.load_user_local_models(home)["coder-v2"]
    assert reloaded.bundle_sha256 == tagged
    _assert_no_floats(reloaded.to_dict(include_source_layer=True))

    # Positive control 2: v2 attached endpoint alias "endpoint".
    prof_att = local_models.LocalModelProfile.from_dict(
        "att-v2",
        {
            "engine": "custom",
            "lifecycle": "attached",
            "endpoint": "http://127.0.0.1:18080",
            "operator_acknowledged": True,
        },
    )
    assert prof_att.attached_endpoint == "http://127.0.0.1:18080"

    # Negative controls: unknown keys, conflicting v1+v2 alias pairs, and float runtime_params fail closed.
    base_valid: dict[str, Any] = {
        "engine": "llama.cpp",
        "lifecycle": "managed_shared",
        "weights_path": str(weights),
        "executable": str(exe),
    }
    for bad_fields in (
        {"unexpected_key": 123},
        {"source_layer": "system"},
        {"quant": "q4_k_m", "quantization": "q8_0"},
        {"preset": "low_mem", "launch_preset": "max_context"},
        {"runtime_params": {"ctx_size": 4096}, "launch_params": {"ctx_size": 8192}},
        {"runtime_params": {"temperature_milli": 0.5}},
        {"runtime_params": {"unknown_preset_key": 1}},
        {"admin_pinned": "yes"},
    ):
        with pytest.raises(local_models.LocalModelError) as exc_bad:
            local_models.LocalModelProfile.from_dict("bad-prof", {**base_valid, **bad_fields})
        assert exc_bad.value.code == "local_model_config_invalid", bad_fields

    # Negative control: unknown top-level key in local-models.json fails closed.
    lm_path = local_models.local_models_path(home)
    lm_path.write_text(
        json.dumps({"schema_version": 1, "models": {}, "stray_top_key": True}),
        encoding="utf-8",
    )
    if os.name == "posix":
        lm_path.chmod(0o600)
    with pytest.raises(local_models.LocalModelError) as exc_top:
        local_models.load_user_local_models(home)
    assert exc_top.value.code == "local_model_store_untrusted"


# ---------------------------------------------------------------------------
# 5. Recursive Zero-Float JSON Sweep & RFC 8785 JCS Integer-Float Formatting
# ---------------------------------------------------------------------------


def test_jcs_rfc8785_integer_and_scientific_float_formatting() -> None:
    assert gateway_keychain.jcs_canonicalize(1.0) == b"1"
    assert gateway_keychain.jcs_canonicalize(-1.0) == b"-1"
    assert gateway_keychain.jcs_canonicalize(-0.0) == b"0"
    assert gateway_keychain.jcs_canonicalize(0.0) == b"0"
    assert gateway_keychain.jcs_canonicalize(100.0) == b"100"
    assert gateway_keychain.jcs_canonicalize(1e20) == b"100000000000000000000"
    assert gateway_keychain.jcs_canonicalize(1e21) == b"1e+21"
    assert gateway_keychain.jcs_canonicalize(1e-6) == b"0.000001"
    assert gateway_keychain.jcs_canonicalize(1e-7) == b"1e-7"
    assert gateway_keychain.jcs_canonicalize(333333333.33333329) == b"333333333.3333333"
    assert (
        gateway_keychain.jcs_canonicalize({"a": 1.0, "b": 1.5, "c": -0.0})
        == b'{"a":1,"b":1.5,"c":0}'
    )

    for bad_float in (math.nan, math.inf, -math.inf):
        with pytest.raises(gateway_keychain.GatewayKeychainError) as exc_nf:
            gateway_keychain.jcs_canonicalize(bad_float)
        assert exc_nf.value.code == "gateway_custody_mismatch"


def test_recursive_zero_floats_across_keychain_auth_hardware_and_sidecar(tmp_path: Path) -> None:
    # 1. gateway_keychain: GatewayEpochState, GatewaySessionSecret, GatewayCustodyMetadata.
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())
    slot_key = gateway_keychain.slot_key_for_gateway(gw)
    backend = gateway_keychain.InMemorySecretBackend()
    store = gateway_keychain.GatewayCredentialStore(
        tmp_path / "home",
        backend=backend,
        clock=lambda: 1_700_000_123.789,
    )
    secret = gateway_keychain.GatewaySessionSecret(
        slot_key=slot_key,
        gateway_id="corp",
        epoch=1,
        login_generation=1,
        access_token="tok-secret",
        refresh_token="ref-secret",
        token_type="Bearer",
        expires_at=1_700_003_723.789,  # type: ignore[arg-type]
        issued_at=1_700_000_123.789,  # type: ignore[arg-type]
        subject="alice",
        issuer="https://idp.corp.example/oauth2/default",
    )
    assert type(secret.expires_at) is int and secret.expires_at == 1_700_003_723
    assert type(secret.issued_at) is int and secret.issued_at == 1_700_000_123
    secret_json = json.loads(secret.to_payload_bytes().decode("utf-8"))
    _assert_no_floats(secret_json, path="GatewaySessionSecret")

    epoch_state = store.commit_login(gw, secret)
    assert type(epoch_state.expires_at) is int
    _assert_no_floats(epoch_state.to_dict(), path="GatewayEpochState")
    epoch_disk = json.loads(store.epoch_path("corp").read_text(encoding="utf-8"))
    _assert_no_floats(epoch_disk, path="epoch_file")

    meta = store.inspect_metadata_offline(gw, check_backend=True)
    assert type(meta.age_seconds) is int
    assert type(meta.expires_at) is int
    _assert_no_floats(meta.to_dict(), path="GatewayCustodyMetadata")

    # 2. gateway_auth: login_device_flow + LoginResult.to_dict() emit integer timestamps.
    def _oauth_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/device"):
            return httpx.Response(
                200,
                json={
                    "device_code": "dev-1",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://idp.corp.example/verify",
                    "expires_in": 600,
                    "interval": 1,
                },
            )
        if request.url.path.endswith("/token"):
            return httpx.Response(
                200,
                json={
                    "access_token": "live-tok-1",
                    "refresh_token": "live-ref-1",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "sub": "alice",
                },
            )
        if request.url.path.endswith("/health"):
            return httpx.Response(200, json={"zone": "restricted"})
        return httpx.Response(404)

    async def _run_login() -> gateway_auth.LoginResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_oauth_handler)) as client:
            return await gateway_auth.login_device_flow(
                tmp_path / "login-home",
                gw,
                store=gateway_keychain.GatewayCredentialStore(
                    tmp_path / "login-home",
                    backend=gateway_keychain.InMemorySecretBackend(),
                    clock=lambda: 1_700_000_500.625,
                ),
                client=client,
                clock=lambda: 1_700_000_500.625,
                poll_sleep=lambda _s: None,
            )

    login_res = asyncio.run(_run_login())
    login_dict = login_res.to_dict()
    assert type(login_dict["expires_at"]) is int and login_dict["expires_at"] == 1_700_004_100
    _assert_no_floats(login_dict, path="LoginResult")

    # 3. model_hardware: GpuDevice, HardwareProfile, ModelVariantRecommendation, Report emit *_mb / *_milli.
    hw = model_hardware.HardwareProfile(
        platform="linux",
        arch="x86_64",
        cpu_cores_logical=16,
        cpu_cores_physical=8,
        total_ram_bytes=32 * _GIB,
        available_ram_bytes=24 * _GIB,
        gpus=(
            model_hardware.GpuDevice(
                name="RTX 4070",
                vendor="nvidia",
                vram_bytes=12 * _GIB,
                vram_free_bytes=11 * _GIB,
            ),
        ),
        total_vram_bytes=12 * _GIB,
        available_vram_bytes=11 * _GIB,
    )
    entry = catalog.CatalogModelEntry(
        id="coder-7b",
        catalog="corp",
        params_billions=7,
        min_ram_gb=8,
        min_vram_gb=6,
        context_length=16384,
        engines=("llama.cpp",),
        artifacts=(
            {
                "quantization": "q4_k_m",
                "rel_path": "coder-7b-q4.gguf",
                "expected_size": 4 * _GIB,
                "expected_sha256": "a" * 64,
            },
        ),
    )
    report = model_hardware.recommend_model_variants(hw, entry)
    report_dict = report.to_dict()
    _assert_no_floats(report_dict, path="ModelRecommendationReport")
    _assert_no_floats(json.loads(json.dumps(report_dict)), path="ModelRecommendationReportJSON")
    assert report_dict["hardware"]["total_ram_mb"] == 32 * 1024
    assert report_dict["hardware"]["gpus"][0]["vram_mb"] == 12 * 1024
    assert "total_ram_gb" not in report_dict["hardware"]
    assert "vram_gb" not in report_dict["hardware"]["gpus"][0]
    assert report_dict["best"] is not None
    assert type(report_dict["best"]["estimated_memory_mb"]) is int
    assert type(report_dict["best"]["memory_ratio_milli"]) is int
    assert "memory_ratio" not in report_dict["best"]

    # 4. gateway_sidecar: serialize_proxy_config & serialize_connect_config emit integer *_ms.
    proxy_cfg = gateway_proxy.ReverseProxyConfig(
        upstream_base_url="https://gateway.corp.example",
        provider_prefixes=("/v1/openai",),
        connect_timeout=15.0,
        write_timeout=60.0,
        pool_timeout=15.0,
        stream_idle_timeout=0.25,
        epoch_poll_interval=0.05,
    )
    proxy_wire = gateway_sidecar.serialize_proxy_config(proxy_cfg)
    _assert_no_floats(proxy_wire, path="serialize_proxy_config")
    assert proxy_wire["connect_timeout_ms"] == 15_000
    assert proxy_wire["stream_idle_timeout_ms"] == 250
    assert proxy_wire["epoch_poll_interval_ms"] == 50
    round_proxy = gateway_sidecar.deserialize_proxy_config(proxy_wire)
    assert round_proxy.stream_idle_timeout == pytest.approx(0.25)
    assert round_proxy.epoch_poll_interval == pytest.approx(0.05)

    connect_cfg = gateway_connect.ConnectRelayConfig(
        broker=gateway_connect.ConnectBrokerConfig(
            broker_url="https://connect-broker.corp.example",
            zone_header="X-Corp-Zone",
            expected_zone="restricted",
        ),
        run_allowed_hosts=("git.corp.example",),
        blocked_hosts=("api.openai.com",),
        client_hello_timeout=2.5,
        header_timeout=15.0,
        dial_timeout=10.0,
        epoch_poll_interval=0.05,
    )
    connect_wire = gateway_sidecar.serialize_connect_config(connect_cfg)
    _assert_no_floats(connect_wire, path="serialize_connect_config")
    assert connect_wire["client_hello_timeout_ms"] == 2_500
    assert connect_wire["epoch_poll_interval_ms"] == 50
    round_connect = gateway_sidecar.deserialize_connect_config(connect_wire)
    assert round_connect.client_hello_timeout == pytest.approx(2.5)
    assert round_connect.epoch_poll_interval == pytest.approx(0.05)

    # Sidecar Acquire RPC request built by GatewaySidecarClient has ZERO floats.
    sent_payloads: list[dict[str, Any]] = []
    client_stub = gateway_sidecar.GatewaySidecarClient()

    def _capture_rpc(payload: Mapping[str, Any]) -> dict[str, Any]:
        sent_payloads.append(dict(payload))
        client_stub._last_secret_doc = {"proxy_cap": "a" * 64}
        return {
            "ok": True,
            "session": {
                "session_id": "gw-1",
                "gateway_id": "corp",
                "idempotency_token": payload["idempotency_token"],
                "holder_pid": os.getpid(),
                "proxy_port": 40001,
                "proxy_url": "http://127.0.0.1:40001",
                "capability_header": "X-Csk-Cap",
                "connect_port": None,
                "connect_url": None,
                "connect_cap": None,
                "connect_auth_mode": "none",
                "sidecar_pid": os.getpid(),
                "state": "bound",
            },
        }

    client_stub._rpc = _capture_rpc  # type: ignore[method-assign]
    client_stub.acquire(
        gateway_id="corp",
        proxy_config=proxy_cfg,
        connect_config=connect_cfg,
        holder_pid=os.getpid(),
        bind_timeout_seconds=0.25,
    )
    assert len(sent_payloads) == 1
    assert sent_payloads[0]["bind_timeout_ms"] == 250
    _assert_no_floats(sent_payloads[0], path="GatewaySidecarClient.acquire")


# ---------------------------------------------------------------------------
# 6. Verbatim Conformance Vector Replay (curator-catalog/2,
#    curator-local-model-profile/2, curator-model-bundle-sha256/2, local_file)
# ---------------------------------------------------------------------------

_VERBATIM_WIRE_CATALOG_VECTORS_JSON: tuple[str, ...] = (
    r'''{"case_id":"w4b-wire-catalog-admit","expected":{"outputs":{"type":"curator-catalog/2"},"refusal_code":null,"verdict":"admit"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-forbidden-ca-in-template","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","ca_bundle_path":"/etc/ssl/evil.pem","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-forbidden-executable-preset","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"executable":"/bin/sh","flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-template-ssrf","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://127.0.0.1/gw"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-template-forbidden-header","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"Cookie","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-template-bare-psl","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":[".co.uk"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-rlp-model-only-admit","expected":{"outputs":{"type":"curator-catalog/2"},"refusal_code":null,"verdict":"admit"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"model":"sonnet"},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-unsafe-recommended-env","expected":{"refusal_code":"ENV_RESERVED_NAME","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000","OPENAI_API_KEY":"x"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-dup-model-file","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-model-https-ssrf","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://127.0.0.1/m.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-tpl-prefix-dotdot","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic/../admin"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"https","url":"https://models.corp.example/gguf/model-00001-of-00002.gguf"},{"fetcher":"huggingface","file":"model-00001-of-00002.gguf","repo":"Qwen/Qwen3-Coder-32B-GGUF","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-catalog-torrent-url-ssrf","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"doc":{"catalog_id":"corp","gateway_templates":{"corp-llm":{"auth_header":"x-gateway-token","client_id":"curator-gateway-cli","connect_broker_url":"https://connect-broker.corp.example","connect_login_allowed_hosts":["platform.claude.com","auth.openai.com"],"connect_run_allowed_hosts":["platform.claude.com"],"display_name":"Corporate LLM Egress Gateway","extra_headers":{"x-egress-zone":"eu-west"},"issuer":"https://idp.corp.example/realms/main","provider_prefixes":{"anthropic":"/anthropic","openai":"/openai/v1"},"upstream_base_url":"https://gateway.corp.example/gateway"}},"models":{"qwen3-coder-32b":{"artifacts":{"q4_k_m":{"files":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"format":"gguf","launch_presets":{"medium_ctx":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":32768,"flash_attn":"on","gpu_layers":99,"jinja":true,"min_memory_gb":32,"parallel":2,"temperature_milli":200}},"min_hardware":{"accelerator":["metal","cuda","rocm","cpu"],"memory_gb":24},"recommended_hardware":{"memory_gb":32},"sources":[{"fetcher":"bittorrent","torrent_url":"https://169.254.169.254/latest.torrent"}]}},"dialects":["openai_chat","openai_responses","anthropic"],"display_name":"Qwen3 Coder 32B","family":"qwen3","supported_engines":["llama.cpp","strata","mlx-lm"]}},"overlays":{"swift-testing":{"default_weight":60,"dir":"capabilities/swift-testing","source":"https://git.corp.example/ai/ios-profiles.git"}},"profiles":{"ios-engineer":{"dir":"roles/ios-engineer","display_name":"iOS Engineer (Corporate)","gateway_mode":"required","gateway_slot":"corp-llm","recommended_launch_params":{"effort":"high","model":"claude-sonnet-4","safe_launch_env":{"BASH_MAX_OUTPUT_LENGTH":"64000"}},"recommended_overlays":["corp/swift-testing"],"source":"https://git.corp.example/ai/ios-profiles.git"}},"schema_version":2,"skills":{"ios-accessibility":{"dir":"skills/ios-accessibility","source":"https://git.corp.example/ai/ios-profiles.git"}},"type":"curator-catalog/2"},"enabled_modules":["core","network-gateway-v1"]}}''',
)

_VERBATIM_WIRE_LOCAL_MODEL_VECTORS_JSON: tuple[str, ...] = (
    r'''{"case_id":"w4b-wire-local-model-profile-admit","expected":{"outputs":{"type":"curator-local-model-profile/2"},"refusal_code":null,"verdict":"admit"},"inputs":{"doc":{"attached_endpoint":null,"dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"managed_shared","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-loopback-admit","expected":{"outputs":{"type":"curator-local-model-profile/2"},"refusal_code":null,"verdict":"admit"},"inputs":{"doc":{"attached_endpoint":"http://127.0.0.1:8080","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-uds-96b-admit","expected":{"outputs":{"type":"curator-local-model-profile/2"},"refusal_code":null,"verdict":"admit"},"inputs":{"doc":{"attached_endpoint":"/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-uds-97b","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":"/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-non-loopback","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":"https://remote.example/v1","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-userinfo-ssrf","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":"http://127.0.0.1:8080@evil.example/v1","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-attached-uds-traversal","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":"/var/run/../etc/shadow","dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"attached","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-readiness-dotdot","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":null,"dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"managed_shared","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health/../secret","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
    r'''{"case_id":"w4b-wire-local-model-dup-extra-files","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"doc":{"attached_endpoint":null,"dialects":["openai_chat","openai_responses","anthropic"],"driver":"local-loopback-backend","engine":"llama.cpp","executable":"/opt/homebrew/bin/llama-server","executable_closure_sha256":null,"extra_model_files":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"idle_shutdown_seconds":300,"lifecycle_mode":"managed_shared","model_profile_id":"qwen3-coder-32b-q4","no_cloud_fallback":true,"readiness_probe":{"path":"/health","timeout_seconds":120},"runtime_params":{"cache_type_k":"q8_0","cache_type_v":"q8_0","ctx_size":65536,"flash_attn":"on","gpu_layers":99,"jinja":true,"operator_extra_args":[],"parallel":2,"reasoning_format":"deepseek","temperature_milli":200},"schema_version":2,"served_model_id":"qwen3-coder-32b","type":"curator-local-model-profile/2","weights_path":"/var/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","weights_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"enabled_modules":["core","network-gateway-v1"]}}''',
)

_VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS_JSON: tuple[str, ...] = (
    r'''{"case_id":"w4b-digest-model-bundle-admit","expected":{"outputs":{"digest":"sha256:d4f474b6b799df51608bb764e791681ef89dc10d928a13988fca41902fe5bc16"},"refusal_code":null,"verdict":"admit"},"inputs":{"entries":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-permuted-admit","expected":{"outputs":{"digest":"sha256:d4f474b6b799df51608bb764e791681ef89dc10d928a13988fca41902fe5bc16"},"refusal_code":null,"verdict":"admit"},"inputs":{"entries":[{"bytes":8192,"rel_path":"model-00002-of-00002.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-dup-relpath","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":4096,"rel_path":"model-00001-of-00002.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-empty","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-bad-entry-type","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":["not-an-object"],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-zero-bytes","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":0,"rel_path":"a.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-bounds-admit","expected":{"outputs":{"digest":"sha256:f9ef92c438e8902d14051ff600917fc2309c04b47a0b826e573e540b34496dd6"},"refusal_code":null,"verdict":"admit"},"inputs":{"entries":[{"bytes":1,"rel_path":"min.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":9007199254740991,"rel_path":"max.gguf","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-overflow-bytes","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":9007199254740992,"rel_path":"a.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-escape-path","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":100,"rel_path":"../escape.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-non-nfc-path","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":100,"rel_path":"cafe\u0301.gguf","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"kind":"model_bundle_sha256"}}''',
    r'''{"case_id":"w4b-digest-model-bundle-bad-sha256","expected":{"refusal_code":"WIRE_MEMBER","verdict":"refuse"},"inputs":{"entries":[{"bytes":100,"rel_path":"a.gguf","sha256":"xyz"}],"kind":"model_bundle_sha256"}}''',
)

_VERBATIM_MFET_LOCAL_FILE_VECTORS_JSON: tuple[str, ...] = (
    r'''{"case_id":"w4b-mfet-local-file-admit","expected":{"outputs":{"fetcher_admitted":true},"refusal_code":null,"verdict":"admit"},"inputs":{"fetcher":"local_file","local_file_allowed_roots":["/var/shared-models"],"local_file_path":"/var/shared-models/qwen3.gguf","op":"model_fetcher"}}''',
    r'''{"case_id":"w4b-mfet-local-file-outside-root","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"fetcher":"local_file","local_file_allowed_roots":["/var/shared-models"],"local_file_path":"/etc/passwd","op":"model_fetcher"}}''',
    r'''{"case_id":"w4b-mfet-local-file-traversal","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"fetcher":"local_file","local_file_allowed_roots":["/var/shared-models"],"local_file_path":"/var/shared-models/../etc/passwd","op":"model_fetcher"}}''',
    r'''{"case_id":"w4b-mfet-local-file-empty-root-bypass","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"fetcher":"local_file","local_file_allowed_roots":[""],"local_file_path":"/etc/shadow","op":"model_fetcher"}}''',
    r'''{"case_id":"w4b-mfet-local-file-slash-root-bypass","expected":{"refusal_code":"TRANSPORT_ENDPOINT_DENIED","verdict":"refuse"},"inputs":{"fetcher":"local_file","local_file_allowed_roots":["/"],"local_file_path":"/etc/shadow","op":"model_fetcher"}}''',
)

_VERBATIM_WIRE_CATALOG_VECTORS: list[dict[str, Any]] = [
    json.loads(raw) for raw in _VERBATIM_WIRE_CATALOG_VECTORS_JSON
]
_VERBATIM_WIRE_LOCAL_MODEL_VECTORS: list[dict[str, Any]] = [
    json.loads(raw) for raw in _VERBATIM_WIRE_LOCAL_MODEL_VECTORS_JSON
]
_VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS: list[dict[str, Any]] = [
    json.loads(raw) for raw in _VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS_JSON
]
_VERBATIM_MFET_LOCAL_FILE_VECTORS: list[dict[str, Any]] = [
    json.loads(raw) for raw in _VERBATIM_MFET_LOCAL_FILE_VECTORS_JSON
]


@pytest.mark.parametrize(
    "vector",
    _VERBATIM_WIRE_CATALOG_VECTORS,
    ids=[v["case_id"] for v in _VERBATIM_WIRE_CATALOG_VECTORS],
)
def test_verbatim_wire_catalog_vectors(vector: dict[str, Any]) -> None:
    assert len(_VERBATIM_WIRE_CATALOG_VECTORS) == 12
    doc = vector["inputs"]["doc"]
    verdict = vector["expected"]["verdict"]
    if verdict == "admit":
        manifest = catalog.parse_catalog_manifest(doc, catalog_name=doc["catalog_id"])
        assert manifest.schema == "curator-catalog/2"
        assert manifest.schema_version == 2
        assert manifest.catalog_id == doc["catalog_id"]
        assert "corp-llm" in manifest.gateway_templates
        assert "qwen3-coder-32b" in manifest.models
        assert "ios-engineer" in manifest.profiles
        assert "swift-testing" in manifest.overlays
        assert "ios-accessibility" in manifest.skills
        _assert_no_floats(manifest.to_dict(), path=vector["case_id"])
    else:
        with pytest.raises(catalog.CatalogError) as exc_info:
            catalog.parse_catalog_manifest(doc, catalog_name=doc["catalog_id"])
        assert exc_info.value.code in {"catalog_manifest_invalid", "catalog_gateway_template_invalid"}


@pytest.mark.parametrize(
    "vector",
    _VERBATIM_WIRE_LOCAL_MODEL_VECTORS,
    ids=[v["case_id"] for v in _VERBATIM_WIRE_LOCAL_MODEL_VECTORS],
)
def test_verbatim_wire_local_model_profile_vectors(vector: dict[str, Any]) -> None:
    assert len(_VERBATIM_WIRE_LOCAL_MODEL_VECTORS) == 9
    doc = vector["inputs"]["doc"]
    verdict = vector["expected"]["verdict"]
    if verdict == "admit":
        prof = local_models.LocalModelProfile.from_dict(doc["model_profile_id"], doc)
        assert prof.id == doc["model_profile_id"]
        assert prof.engine == doc["engine"]
        assert prof.lifecycle == doc["lifecycle_mode"]
        assert prof.served_model_id == doc["served_model_id"]
        _assert_no_floats(prof.to_dict(include_source_layer=True), path=vector["case_id"])
    else:
        with pytest.raises(local_models.LocalModelError) as exc_info:
            local_models.LocalModelProfile.from_dict(doc["model_profile_id"], doc)
        assert exc_info.value.code in {"local_model_config_invalid", "local_model_endpoint_invalid"}


@pytest.mark.parametrize(
    "vector",
    _VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS,
    ids=[v["case_id"] for v in _VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS],
)
def test_verbatim_model_bundle_digest_vectors(vector: dict[str, Any]) -> None:
    assert len(_VERBATIM_DIGEST_MODEL_BUNDLE_VECTORS) == 11
    entries = vector["inputs"]["entries"]
    verdict = vector["expected"]["verdict"]
    if verdict == "admit":
        digest = model_fetchers.compute_bundle_sha256(entries)
        assert digest == vector["expected"]["outputs"]["digest"]
    else:
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_info:
            model_fetchers.compute_bundle_sha256(entries)
        assert exc_info.value.code == "model_manifest_invalid"


@pytest.mark.parametrize(
    "vector",
    _VERBATIM_MFET_LOCAL_FILE_VECTORS,
    ids=[v["case_id"] for v in _VERBATIM_MFET_LOCAL_FILE_VECTORS],
)
def test_verbatim_local_file_confinement_vectors(vector: dict[str, Any]) -> None:
    assert len(_VERBATIM_MFET_LOCAL_FILE_VECTORS) == 5
    roots = [absolute(root) for root in vector["inputs"]["local_file_allowed_roots"]]
    target = absolute(vector["inputs"]["local_file_path"])
    verdict = vector["expected"]["verdict"]
    if verdict == "admit":
        matched_root, rel_parts = model_fetchers.LocalFileFetcher._match_allowed_root(target, roots)
        assert str(matched_root).replace("\\", "/").endswith("/var/shared-models")
        assert rel_parts == ("qwen3.gguf",)
    else:
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_info:
            model_fetchers.LocalFileFetcher._match_allowed_root(target, roots)
        assert exc_info.value.code in {"model_fetcher_disallowed", "model_staging_unsafe"}


# ---------------------------------------------------------------------------
# 7. Canonical v2 Edge Cases, Bare-Root Refusal & Root Ancestor Custody
# ---------------------------------------------------------------------------


def test_catalog_v2_gateway_mode_none_extensions_and_bundle_bad_entries() -> None:
    base_doc: dict[str, Any] = json.loads(_VERBATIM_WIRE_CATALOG_VECTORS_JSON[0])["inputs"]["doc"]

    # Positive control: gateway_mode="none" and valid non_critical extensions admit cleanly.
    ok_doc = json.loads(json.dumps(base_doc))
    ok_doc["profiles"]["ios-engineer"]["gateway_mode"] = "none"
    ok_doc["profiles"]["ios-engineer"].pop("gateway_slot", None)
    ok_doc["extensions"] = {"non_critical": {"corp.example/meta": {"tier": "gold", "rev": 3}}}
    manifest = catalog.parse_catalog_manifest(ok_doc, catalog_name="corp")
    assert manifest.profiles["ios-engineer"].gateway_mode == "none"
    _assert_no_floats(manifest.to_dict(), path="catalog_v2_none")

    # Negative controls: critical extensions, ca_pem, ca_bundle, unknown RLP key, unknown artifact key.
    bad_critical = json.loads(json.dumps(base_doc))
    bad_critical["extensions"] = {"critical": {"corp.example/require-hsm": {"v": 1}}}
    with pytest.raises(catalog.CatalogError) as exc_crit:
        catalog.parse_catalog_manifest(bad_critical, catalog_name="corp")
    assert exc_crit.value.code == "catalog_manifest_invalid"

    for bad_ca_key in ("ca_pem", "ca_bundle"):
        bad_tpl = json.loads(json.dumps(base_doc))
        bad_tpl["gateway_templates"]["corp-llm"][bad_ca_key] = "-----BEGIN CERTIFICATE-----"
        with pytest.raises(catalog.CatalogError) as exc_ca:
            catalog.parse_catalog_manifest(bad_tpl, catalog_name="corp")
        assert exc_ca.value.code == "catalog_gateway_template_invalid", bad_ca_key

    bad_rlp = json.loads(json.dumps(base_doc))
    bad_rlp["profiles"]["ios-engineer"]["recommended_launch_params"]["unknown_field"] = "nope"
    with pytest.raises(catalog.CatalogError) as exc_rlp:
        catalog.parse_catalog_manifest(bad_rlp, catalog_name="corp")
    assert exc_rlp.value.code == "catalog_manifest_invalid"

    bad_art = json.loads(json.dumps(base_doc))
    bad_art["models"]["qwen3-coder-32b"]["artifacts"]["q4_k_m"]["unexpected_key"] = True
    with pytest.raises(catalog.CatalogError) as exc_art:
        catalog.parse_catalog_manifest(bad_art, catalog_name="corp")
    assert exc_art.value.code == "catalog_manifest_invalid"

    # compute_bundle_sha256 rejects malformed entry types with typed ModelFetcherError (never ValueError/TypeError).
    for bad_entries in (["not-an-object"], ["abc"], [123], [("a.gguf", 10)], "not-a-list"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_bundle:
            model_fetchers.compute_bundle_sha256(bad_entries)  # type: ignore[arg-type]
        assert exc_bundle.value.code == "model_manifest_invalid", repr(bad_entries)


def test_local_model_profile_v2_unknown_keys_utf8_uds_and_roundtrip(tmp_path: Path) -> None:
    base_doc: dict[str, Any] = json.loads(_VERBATIM_WIRE_LOCAL_MODEL_VECTORS_JSON[0])["inputs"]["doc"]
    prof = local_models.LocalModelProfile.from_dict(base_doc["model_profile_id"], base_doc)
    assert "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" in prof.all_referenced_digests()

    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    local_models.save_user_local_models(home, {prof.id: prof})
    reloaded = local_models.load_user_local_models(home)[prof.id]
    assert reloaded.id == prof.id
    assert reloaded.served_model_id == "qwen3-coder-32b"
    assert reloaded.readiness_probe == {"path": "/health", "timeout_seconds": 120}
    assert reloaded.idle_shutdown_seconds == 300
    assert len(reloaded.extra_model_files) == 1
    _assert_no_floats(reloaded.to_dict(include_source_layer=True), path="local_model_v2_roundtrip")

    # Negative controls on canonical v2 documents: unknown keys, bad envelope fields, critical extensions,
    # and multi-byte UTF-8 UDS path exceeding 96 bytes (49 chars = 97 UTF-8 bytes).
    for mut in (
        {"unexpected_key": 1},
        {"lifecycle": "managed_shared"},
        {"type": "curator-local-model-profile/1"},
        {"schema_version": 1},
        {"driver": "other-driver"},
        {"model_profile_id": "different-id"},
        {"extensions": {"critical": {"corp.example/strict": {"x": 1}}}},
    ):
        bad = {**base_doc, **mut}
        with pytest.raises(local_models.LocalModelError) as exc_bad:
            local_models.LocalModelProfile.from_dict(base_doc["model_profile_id"], bad)
        assert exc_bad.value.code == "local_model_config_invalid", mut

    utf8_97b = "/" + ("\u00e9" * 48)
    assert len(utf8_97b.encode("utf-8")) == 97
    bad_uds = {**base_doc, "lifecycle_mode": "attached", "attached_endpoint": utf8_97b}
    with pytest.raises(local_models.LocalModelError) as exc_uds:
        local_models.LocalModelProfile.from_dict(base_doc["model_profile_id"], bad_uds)
    assert exc_uds.value.code == "local_model_endpoint_invalid"


def test_config_and_local_file_fetcher_refuse_bare_roots_and_ancestor_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. config._parse_network_config refuses bare filesystem/drive roots while admitting real dirs.
    shared = absolute("/var/shared-models")
    ok_net = config._parse_network_config({"local_file_allowed_roots": [shared, "~/models"]})
    assert ok_net.local_file_allowed_roots == (shared, "~/models")

    for bare_root in ("/", "///", "/.", "/..", "C:\\", "C:/", "C:", "\\\\?\\C:\\"):
        with pytest.raises(config.ConfigError, match="network_config_invalid"):
            config._parse_network_config({"local_file_allowed_roots": [bare_root]})

    # 2. LocalFileFetcher._match_allowed_root & open_confined_path refuse bare roots directly.
    for bare_root in ("/", "///", "C:\\", "C:/", ""):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_match:
            model_fetchers.LocalFileFetcher._match_allowed_root("/etc/shadow", [bare_root])
        assert exc_match.value.code == "model_fetcher_disallowed", repr(bare_root)

        with pytest.raises(model_fetchers.ModelFetcherError) as exc_open:
            model_fetchers.LocalFileFetcher.open_confined_path("/etc/shadow", [bare_root])
        assert exc_open.value.code == "model_fetcher_disallowed", repr(bare_root)

    # 3. Intermediate ancestor Windows reparse point refused fail-closed.
    parent_dir = tmp_path / "win_parent"
    child_root = parent_dir / "models"
    child_root.mkdir(parents=True)
    weights = child_root / "m.gguf"
    weights.write_bytes(b"payload")
    orig_lstat = Path.lstat

    def _reparse_ancestor_lstat(self: Path) -> Any:
        st = orig_lstat(self)
        if self == parent_dir:
            return SimpleNamespace(st_mode=st.st_mode, st_uid=getattr(st, "st_uid", 0), st_reparse_tag=0xA0000003)
        return st

    monkeypatch.setattr(Path, "lstat", _reparse_ancestor_lstat)
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_rp_anc:
        model_fetchers.LocalFileFetcher.open_confined_path(weights, (str(child_root),))
    assert exc_rp_anc.value.code == "model_staging_unsafe"
    monkeypatch.undo()

    if os.name == "posix":
        # 4. Live POSIX: non-root intermediate ancestor symlink MUST be refused before O_NOFOLLOW open!
        outside = tmp_path / "outside_store"
        outside_sub = outside / "sub"
        outside_sub.mkdir(parents=True)
        secret_payload = b"secret-model-bytes"
        (outside_sub / "secret.gguf").write_bytes(secret_payload)

        user_link = tmp_path / "user_anc_link"
        os.symlink(outside, user_link)
        aliased_root = user_link / "sub"

        if os.geteuid() != 0:
            with pytest.raises(model_fetchers.ModelFetcherError) as exc_anc_sym:
                model_fetchers.LocalFileFetcher.open_confined_path(
                    aliased_root / "secret.gguf",
                    (str(aliased_root),),
                )
            assert exc_anc_sym.value.code == "model_staging_unsafe"

            csk_home = tmp_path / "csk-home-anc"
            anc_policy = model_fetchers.FetchPolicy(local_file_allowed_roots=(str(aliased_root),))
            anc_spec = model_fetchers.FetchArtifactSpec.single(
                fetcher="local_file",
                source=str(aliased_root / "secret.gguf"),
                rel_path="secret.gguf",
                expected_size=len(secret_payload),
                expected_sha256=_sha256(secret_payload),
            )
            with pytest.raises(model_fetchers.ModelFetcherError) as exc_fetch_anc:
                model_fetchers.fetch_model_artifact(anc_spec, csk_home=csk_home, policy=anc_policy, reuse_cas=False)
            assert exc_fetch_anc.value.code == "model_staging_unsafe"

        # 5. Positive control: root-owned intermediate symlink (like macOS /var -> private/var) is admitted!
        def _root_owned_link_lstat(self: Path) -> Any:
            st = orig_lstat(self)
            if self == user_link:
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_uid=0,
                    st_ino=st.st_ino,
                    st_dev=st.st_dev,
                )
            return st

        monkeypatch.setattr(Path, "lstat", _root_owned_link_lstat)
        fd, st_res, _opened = model_fetchers.LocalFileFetcher.open_confined_path(
            aliased_root / "secret.gguf",
            (str(aliased_root),),
        )
        try:
            assert st_res.st_size == len(secret_payload)
        finally:
            os.close(fd)
