"""Profile lifecycle and checked projection of immutable package trees."""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import agent_config, config, protocol_json
from .agent_profiles_graph import declaration, graph, read_manifest
from .agent_profiles_store import (
    Package, ProfileError, checked_dir, digest, fields, ident, protected,
    record, render, save, scan, validate_gateway_mode, validate_gateway_slot,
    write_tree,
)
from .identifiers import is_valid_identifier
from .locking import ManagerHomeLock
from .terminal import terminal_text

HEX = re.compile(r"[a-f0-9]{64}")
DIGEST_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_RESERVED_GATEWAY_IDS = frozenset({"direct", "inherit", "auto", "none", "local"})
_RECOMMENDED_PARAM_FLAT_KEYS = frozenset({"env", "model", "effort", "args"})


def _locations(home: Path, *, create: bool = False) -> tuple[Path, Path, Path]:
    protected(home, True)
    env = checked_dir(home / "environments", create=create)
    return tuple(checked_dir(env / name, create=create) for name in ("profiles", "store", "locks"))  # type: ignore[return-value]


def _pin(lock: dict[str, Any]) -> str:
    return hashlib.sha256(protocol_json.canonical_bytes(lock)).hexdigest()


def _wire(name: str, data: Any, code: str) -> None:
    try:
        agent_config.validate_wire(name, data)
    except config.ConfigError as exc:
        raise ProfileError(code) from exc


def _attestation_path(home: Path, member: dict[str, Any], *, create: bool = False) -> Path:
    key = _pin({k: member.get(k) for k in ("kind", "source", "commit", "directory")})
    root = checked_dir(checked_dir(home) / "environments")
    return checked_dir(root / "git-attestations", create=create) / key


def expected_git_digest(home: Path, member: dict[str, Any]) -> str:
    try:
        attestation = record(_attestation_path(home, member))
    except FileNotFoundError as exc:
        raise ProfileError("environment_store_untrusted") from exc
    fields(attestation, {"commit", "tree_sha256"}, {"signers", "executables"}, "environment_store_untrusted")
    sha = attestation["tree_sha256"]
    if attestation["commit"] != member["commit"] or not isinstance(sha, str) or not HEX.fullmatch(sha):
        raise ProfileError("environment_store_untrusted")
    return sha


def validate_profile_lock(lock: Any) -> None:
    if isinstance(lock,dict) and lock.get("schema_version") == 2:
        from .agent_env_validation import _validator
        if not _validator("v1/context-lock-v2.schema.json").is_valid(lock):
            raise ProfileError("environment_store_untrusted")
    elif isinstance(lock,dict) and lock.get("schema_version")==5:
        _wire("context-lock-v5",lock,"profile_skill_plan_invalid")
        from .agent_profiles_skills import hash_value,verify_edges
        if hash_value(lock["skill_plan"]) != lock["skill_plan_sha256"]:
            raise ProfileError("profile_skill_plan_binding_invalid")
        verify_edges(lock)
    else:
        _wire("context-lock-v4",lock,"environment_store_untrusted")


def validated_installed_lock(value: Any, pin: str) -> dict[str, Any]:
    """Validate a pinned context lock for inspection without performing migration."""
    from .agent_env_validation import _semantic, _validator

    version = value.get("schema_version") if isinstance(value, dict) else None
    schema = f"context-lock-v{version}.schema.json"
    if version == 1:
        if not _validator(f"v1/{schema}").is_valid(value):
            raise ProfileError("environment_store_untrusted")
    else:
        validate_profile_lock(value)
    _semantic(schema, value)
    if _pin(value) != pin:
        raise ProfileError("environment_store_untrusted", "profile lock digest mismatch")
    return dict(value)


def _registration(regs: Path, name: str, *, path: Path | None = None) -> dict[str, Any]:
    ident(name)
    from .agent_profiles_purge import ticket
    if ticket(regs.parent.parent,name):
        raise ProfileError("profile_purge_in_progress")
    try:
        raw = record(path or regs / (name + ".json"))
    except FileNotFoundError as exc:
        raise ProfileError("profile_unknown", name) from exc
    return validate_registration(raw, name)


def validate_registration(raw: Any, name: str) -> dict[str, Any]:
    """Validate the identity and lock pointer shared by current and retained registrations."""
    ident(name)
    fields(
        raw,
        {"name", "source", "overlays", "lock", "entries", "imported"},
        {"command_fragment", "previous", "gateway", "gateway_slot", "gateway_mode", "catalog"},
        "environment_store_untrusted",
    )
    if raw["name"] != name or not isinstance(raw["lock"], str) or not HEX.fullmatch(raw["lock"]) or not isinstance(raw["entries"], list):
        raise ProfileError("environment_store_untrusted")
    if "gateway" in raw and (not isinstance(raw["gateway"], str) or not is_valid_identifier(raw["gateway"])):
        raise ProfileError("environment_store_untrusted")
    if "gateway_slot" in raw:
        try:
            validate_gateway_slot(raw["gateway_slot"], "environment_store_untrusted")
        except ProfileError:
            raise ProfileError("environment_store_untrusted") from None
    if "gateway_mode" in raw:
        try:
            validate_gateway_mode(raw["gateway_mode"], "environment_store_untrusted")
        except ProfileError:
            raise ProfileError("environment_store_untrusted") from None
    if "catalog" in raw and (not isinstance(raw["catalog"], str) or not is_valid_identifier(raw["catalog"])):
        raise ProfileError("environment_store_untrusted")
    return dict(raw)


def _list(regs: Path) -> list[str]:
    return sorted(ident(path.stem) for path in regs.iterdir() if path.suffix == ".json")


def _load_config(home: Path) -> config.GlobalConfig:
    path = config.config_path()
    return config.load_config(path if path.parent == home else home / "config.json", quiet=True)


def installed_profile_has_mcp(home: Path) -> bool:
    """Check current registered locks without running package or profile resolution."""
    try:
        (home / "environments").lstat()
        env = checked_dir(checked_dir(home) / "environments")
        registrations = checked_dir(env / "profiles")
    except FileNotFoundError:
        return False
    for name in _list(registrations):
        registration = _registration(registrations, name)
        pin = registration["lock"]
        lock = validated_installed_lock(record(checked_dir(env / "locks") / pin), pin)
        if any(member["kind"] == "mcp" for member in lock["members"]):
            return True
    return False


def load_profile(csk_home: Path, name: str | None = None, env_id: str = "claude_code", *, _reconciling: bool = False, _retained: Path | None = None) -> dict[str, Any]:
    cfg = _load_config(csk_home)
    policy = cfg.agent_policy()
    name = name or policy.get("scoped_current", {}).get(env_id) or policy.get("current_profile")
    if name is None:
        raise ProfileError("profile_unknown", "no current profile")
    try:
        regs, store, locks = _locations(csk_home)
    except FileNotFoundError as exc:
        raise ProfileError("profile_unknown", ident(name)) from exc
    meta = _registration(regs, name, path=_retained)
    try:
        lock = record(locks / meta["lock"])
        validate_profile_lock(lock)
        if _pin(lock) != meta["lock"]:
            raise ProfileError("environment_store_untrusted")
        if not _reconciling and policy.get("overlays", {}).get(name, []) != meta["overlays"]:
            raise ProfileError("composition_lock_mismatch")
        packages: list[Package] = []
        for row in meta["entries"]:
            fields(row, {"source", "digest", "kind", "name"}, set(), "environment_store_untrusted")
            sha = row["digest"]
            if not isinstance(sha, str) or not HEX.fullmatch(sha):
                raise ProfileError("environment_store_untrusted")
            m = next(m for m in lock["members"] if (m["kind"], m["name"]) == (row["kind"], row["name"]))
            if "state_sha256" in m:
                if m["state_sha256"] != sha:
                    raise ProfileError("environment_store_untrusted")
                if "local" in row["source"]:
                    from .agent_legacy_profile import local_tree
                    if (name != "default" or m["name"] != "default" or row["source"].get("local") != "default"
                            or sha != digest(local_tree())):
                        raise ProfileError("environment_store_untrusted")
                elif not Path(row["source"]["path"]).is_absolute():
                    raise ProfileError("environment_store_untrusted")
                else:
                    scan(Path(row["source"]["path"]), source=True, metadata=True)
            else:
                if expected_git_digest(csk_home, m) != sha:
                    raise ProfileError("environment_store_untrusted")
            files, dirs = scan(store / sha)
            if digest(files) != sha:
                raise ProfileError("environment_store_untrusted")
            manifest = read_manifest(m["kind"], files, dirs, path="state_sha256" in m)
            if row["source"].get("local") == "default":
                manifest["requires"] = {"skills":row["source"]["skills"]}
            if manifest.get("name", row["name"]) != row["name"]:
                raise ProfileError("environment_store_untrusted")
            packages.append(Package(manifest, files, dirs, row["source"], m))
        if sorted((p.member for p in packages), key=lambda m: (m["kind"], m["name"])) != lock["members"]:
            raise ProfileError("environment_store_untrusted")
        return project_verified(csk_home, cfg, policy, name, meta, lock, packages, store, env_id)
    except (OSError, TypeError, KeyError, StopIteration) as exc:
        raise ProfileError("environment_store_untrusted") from exc


def project_verified(csk_home: Path, cfg: config.GlobalConfig, policy: dict[str, Any], name: str,
                     meta: dict[str, Any], lock: dict[str, Any], packages: list[Package],
                     store: Path, env_id: str) -> dict[str, Any]:
    """Project a verified lock and captured trees, including transaction-private migration inputs."""
    for pkg in packages:
        m = pkg.member
        if "commit" not in m:
            continue
        from .source_identity import is_allowed
        if not is_allowed(m["source"], cfg.allowed_sources):
            raise ProfileError("source_not_allowed")
        signers = policy.get("source_signers", {}).get(m["source"])
        if signers is not None:
            from .agent_profiles_signers import identity
            evidence = record(_attestation_path(csk_home,m)).get("signers", [])
            if not {identity(rule) for rule in signers}.intersection(evidence):
                raise ProfileError("context_source_signer_rejected")
        elif policy.get("require_source_signers"):
            raise ProfileError("context_source_signers_missing")
        if m["kind"] == "mcp" and not is_allowed(m["source"], tuple(policy.get("mcp_package_allowlist", []))):
            raise ProfileError("mcp_package_not_allowed")
    pin = "sha256:" + meta["lock"]
    precedence = lock.get("precedence", {"winner": "higher-weight", "placement": "winner-last", **policy.get("precedence", {})})
    root_context, system_prompt, ordered = render(packages, {**lock, "precedence":precedence}, pin, env_id, policy)
    root = next(p for p in ordered if p.member["name"] == lock["root"])
    if root.source != meta["source"]:
        raise ProfileError("environment_store_untrusted")
    _validate_overlay_gateway_boundaries(packages, lock["root"])
    marker = {"name": name, "root": lock["root"], "lock_sha256": meta["lock"]}
    if root.source.get("local") == "default":
        marker["kind"] = "local"
    elif "path" in root.source:
        marker.update(kind="path", source_path=root.source["path"])
        if meta["imported"]:
            marker["imported_from_native"] = True
    else:
        req = {key: value for key, value in root.source.items() if key in ("revision", "range", "tag")}
        marker.update(kind="git", source=root.member["source"], requirement=req)
        if "directory" in root.source:
            marker["directory"] = root.source["directory"]
    members = []
    for p in ordered:
        m = {k: v for k, v in p.member.items() if k in ("name", "version", "weight", "overlay", "commit", "state_sha256")}
        if "path" in p.source:
            m["source_path"] = p.source["path"]
        members.append(m)
    settings: dict[str, Any] = {"models": {}, "providers": {}}
    if "agent-models.json" in root.files:
        from .agent_models import validate
        settings = validate(protocol_json.loads_canonical(root.files["agent-models.json"]))
    mcp = {}
    for p in packages:
        if p.member["kind"] != "mcp":
            continue
        if cfg.security_posture == "hardened" and not policy.get("mcp_package_allowlist"):
            raise ProfileError("mcp_package_allowlist_empty")
        server = dict(p.manifest["server"])
        if env_id in server.get("environments", [env_id]):
            permitted = policy.get("passable_env_names", [])
            if permitted is not None:
                requested = server.get("env_names", [])
                server["env_names"] = [n for n in requested if n in permitted]
                if server["env_names"] != requested:
                    print("mcp_env_passthrough_dropped", p.member["name"], file=sys.stderr)
            mcp[p.member["name"]] = server
    command_fragment = meta.get("command_fragment", {})
    roots = [(p.member["name"], p.member["version"], row["path"], p.files["context/" + row["path"]])
             for p in ordered for row in p.manifest.get("context", {}).get("modules", [])
             if row.get("class", "root") == "root" and env_id in row.get("environments", [env_id])]
    muse_seeds = {k: root.files[k] for k in ("config/muse/settings.json", "config/muse/trust.json") if k in root.files}
    from .agent_profiles_skills import derive
    derived_plan, active_skills = derive(csk_home,packages,store=store)
    if lock["schema_version"] == 5 and derived_plan != lock["skill_plan"]:
        raise ProfileError("profile_skill_plan_invalid")
    if command_fragment or any(p.member["kind"]=="skill" for p in packages):
        from .agent_profiles_commands import exports,verify
        expected_exports = exports(packages,store,plan=derived_plan)
        if bool(command_fragment)!=bool(expected_exports):
            raise ProfileError("profile_command_root_invalid")
        if command_fragment:
            verify(csk_home,name,meta["lock"],command_fragment,full=False,expected=expected_exports)
    skill_modes = {}
    for p in packages:
        if p.member["kind"] != "skill":
            continue
        attested = record(_attestation_path(csk_home,p.member)).get("executables")
        if attested is not None:
            if not isinstance(attested,list) or any(not isinstance(rel,str) or rel not in p.files for rel in attested):
                raise ProfileError("environment_store_untrusted")
            skill_modes[p.member["name"]] = set(attested)
    result: dict[str, Any] = dict(
        name=name,
        pin=pin,
        lock=lock,
        command_fragment=command_fragment,
        skill_executables=skill_modes,
        root_modules=roots,
        muse_seeds=muse_seeds,
        root_context=root_context,
        system_prompt=system_prompt,
        marker_profile=marker,
        precedence=precedence,
        members=members,
        mcp=mcp,
        skills={
            p.member["name"]: store / digest(p.files)
            for p in packages
            if p.member["kind"] == "skill"
            and p.member["name"] in active_skills
            and not (
                root.source.get("local") == "default"
                and root.source["skills"].get(p.member["name"], {}).get("mode") == "runtime"
            )
        },
        **settings,
    )
    if "gateway_slot" in root.manifest:
        result["gateway_slot"] = root.manifest["gateway_slot"]
        result["gateway_mode"] = root.manifest.get("gateway_mode", "required")
    elif "gateway_slot" in meta:
        result["gateway_slot"] = meta["gateway_slot"]
        result["gateway_mode"] = meta.get("gateway_mode", "required")
    if "recommended_launch_params" in root.manifest:
        result["recommended_launch_params"] = root.manifest["recommended_launch_params"]
    bound_gateway = meta.get("gateway") or agent_config.lookup_profile_map(cfg.network.gateway_bindings, name)
    if isinstance(bound_gateway, str) and bound_gateway:
        result["gateway"] = bound_gateway
    if "catalog" in meta:
        result["catalog"] = meta["catalog"]
    return result


def model_settings(csk_home: Path, profile: str) -> dict[str, Any]:
    data = load_profile(csk_home, profile)
    return {key: data[key] for key in ("models", "providers")}


def inspect_delta(old: dict[str, Any], previous: dict[str, Any], packages: list[Package], store: Path, *, confirm: bool) -> None:
    def system_inventory(manifest: dict[str, Any], files: dict[str, bytes]) -> dict[str, tuple[Any, bytes]]:
        return {row["path"]: (sorted(row.get("environments", [])), files["context/" + row["path"]])
                for row in manifest.get("context", {}).get("modules", []) if row.get("class") == "system"}

    old_members = {(m["kind"], m["name"]): m for m in previous["members"]}
    new_members = {(p.member["kind"], p.member["name"]): p for p in packages}
    old_digests = {(r["kind"], r["name"]): r["digest"] for r in old["entries"]}
    for key in sorted(old_members.keys() | new_members.keys()):
        before = old_members.get(key)
        p = new_members.get(key)
        after = p.member if p else None
        def describe(m: dict[str, Any]) -> tuple[str, str]:
            return (m.get("version", "-"), "commit:" + m["commit"] if "commit" in m else "state:" + m["state_sha256"])
        if before is None and after:
            print("lock-delta added", *key, *describe(after), file=sys.stderr)
        elif after is None and before:
            print("lock-delta removed", *key, *describe(before), file=sys.stderr)
            continue
        elif before and after:
            ov, op = describe(before)
            nv, np = describe(after)
            if (ov, op) == (nv, np):
                continue
            print("lock-delta moved", *key, ov, "→", nv, op, "→", np, file=sys.stderr)
        if p is None or key[0] == "skill":
            continue
        old_files, dirs = scan(store / old_digests[key]) if before else ({}, set())
        old_manifest = read_manifest(key[0], old_files, dirs, path="state_sha256" in before) if before else {}
        changed = (old_manifest.get("server") != p.manifest.get("server") if key[0] == "mcp" else
                   system_inventory(old_manifest, old_files) != system_inventory(p.manifest, p.files))
        if changed and not confirm:
            # The first published warning revision is required by environments §9.2.
            print("profile_update_system_delta", p.member["name"],
                  "revision B refuses with profile_update_confirmation_required unless --confirm-system-delta is given",
                  file=sys.stderr)


def verify_command_root(csk_home: Path, fragment: dict[str, Any], *, profile_data: dict[str,Any] | None = None) -> Path:
    from .agent_profiles_commands import verify
    try:
        name = ident(fragment["profile"]["name"])
        data = load_profile(csk_home, name) if profile_data is None else profile_data
        decision = {k: fragment[k] for k in ("command_root", "path_prepend")}
        if (fragment.get("fragment") != "launch-env-fragment-v9" or decision != data["command_fragment"]
                or data["pin"] != "sha256:" + fragment["profile"]["lock_sha256"]):
            raise ProfileError("profile_command_root_invalid")
        return verify(csk_home, name, data["pin"][7:], decision, full=True)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise ProfileError("profile_command_root_invalid") from exc


def _parse_bind_gateway_args(raw_entries: Sequence[str] | None) -> dict[str, str]:
    """Parse repeatable ``--bind-gateway <slot>=<local_gw>`` bindings strictly."""
    bindings: dict[str, str] = {}
    if not raw_entries:
        return bindings
    for entry in raw_entries:
        if not isinstance(entry, str) or "=" not in entry:
            raise ProfileError("gateway_config_invalid", "expected --bind-gateway <slot>=<local_gateway>")
        slot_raw, _, gw_raw = entry.partition("=")
        slot = validate_gateway_slot(slot_raw, "gateway_config_invalid")
        if not gw_raw or not is_valid_identifier(gw_raw) or gw_raw.lower() in _RESERVED_GATEWAY_IDS:
            raise ProfileError("gateway_config_invalid", "invalid local gateway identifier in --bind-gateway")
        if slot in bindings and bindings[slot] != gw_raw:
            raise ProfileError("gateway_config_invalid", f"conflicting --bind-gateway entries for slot {slot!r}")
        bindings[slot] = gw_raw
    return bindings


def _validate_confirm_gateway_digest(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or DIGEST_SHA256_RE.fullmatch(raw) is None:
        raise ProfileError("gateway_digest_invalid", "expected --confirm-gateway-digest sha256:<64-hex>")
    return raw


def _validate_overlay_gateway_boundaries(packages: Sequence[Package], root_name: str) -> None:
    """Enforce that overlays and transitive contexts stay strictly content-only regarding gateways."""
    for pkg in packages:
        if pkg.member.get("kind") != "context":
            continue
        if pkg.member.get("name") == root_name:
            continue
        if "gateway_slot" in pkg.manifest or "gateway_mode" in pkg.manifest:
            raise ProfileError(
                "profile_overlay_gateway_forbidden",
                f"overlay or dependency context {pkg.member['name']!r} cannot declare gateway_slot or gateway_mode",
            )


def _manifest_gateway_spec(manifest: Mapping[str, Any]) -> tuple[str | None, str | None]:
    slot = manifest.get("gateway_slot")
    if slot is None:
        return None, None
    mode = manifest.get("gateway_mode", "required")
    return str(slot), str(mode)


def _check_gateway_slot_update_immutability(
    old_manifest: Mapping[str, Any],
    new_manifest: Mapping[str, Any],
) -> None:
    """Refuse silent mutation of gateway_slot or gateway_mode during profile update."""
    old_spec = _manifest_gateway_spec(old_manifest)
    new_spec = _manifest_gateway_spec(new_manifest)
    if old_spec != new_spec:
        raise ProfileError(
            "gateway_slot_mutation_forbidden",
            "profile update cannot mutate gateway_slot or gateway_mode; re-install explicitly to rebind",
        )


def _format_recommended_launch_params(profile_name: str, params: Mapping[str, Any]) -> str:
    """Format validated non-privilege recommended_launch_params safely for operator review."""
    if not params:
        return ""
    lines = [
        f"Recommended launch parameters for profile {terminal_text(profile_name)} (not applied automatically):"
    ]
    is_flat = bool(set(params) & _RECOMMENDED_PARAM_FLAT_KEYS)
    sections: list[tuple[str, Mapping[str, Any]]] = [
        ("default", params) if is_flat else (harness, entry)
        for harness, entry in ([("default", params)] if is_flat else sorted(params.items()))
    ]
    for section_name, entry in sections:
        lines.append(f"  [{terminal_text(section_name)}]")
        if "model" in entry:
            lines.append(f"    model = {terminal_text(entry['model'])}")
        if "effort" in entry:
            lines.append(f"    effort = {terminal_text(entry['effort'])}")
        if "env" in entry and isinstance(entry["env"], Mapping):
            for key, val in sorted(entry["env"].items()):
                lines.append(f"    env.{terminal_text(key)} = {terminal_text(val)}")
        if "args" in entry and isinstance(entry["args"], Sequence) and not isinstance(entry["args"], (str, bytes)):
            rendered_args = " ".join(terminal_text(tok) for tok in entry["args"])
            lines.append(f"    args = {rendered_args}")
    lines.append(
        "  To opt in, run `csk config set environments.profiles."
        f"{terminal_text(profile_name)}.launch_defaults.<harness>....` "
        "or re-run install with `--apply-recommended-launch-params`."
    )
    return "\n".join(lines)


def _plan_recommended_launch_params_apply(
    home: Path,
    cfg: config.GlobalConfig,
    profile_name: str,
    params: Mapping[str, Any],
) -> dict[Path, bytes]:
    """Plan an atomic update to launch-defaults.json for explicitly opted-in non-privilege params."""
    if not params:
        return {}
    from . import launch_defaults

    store = launch_defaults.load_launch_defaults(home)
    is_flat = bool(set(params) & _RECOMMENDED_PARAM_FLAT_KEYS)
    if is_flat:
        targets = [h for h in cfg.default_agents if h in launch_defaults.CANONICAL_HARNESS_IDS]
        if not targets:
            targets = sorted(launch_defaults.CANONICAL_HARNESS_IDS)
        per_harness: dict[str, Mapping[str, Any]] = {h: params for h in targets}
    else:
        per_harness = {str(h): entry for h, entry in params.items() if isinstance(entry, Mapping)}

    profiles_copy: dict[str, dict[str, launch_defaults.LaunchDefaultsEntry]] = {
        prof: dict(entries) for prof, entries in store.profiles.items()
    }
    prof_entries = profiles_copy.setdefault(profile_name, {})
    for harness_id, rec_entry in sorted(per_harness.items()):
        canonical = launch_defaults.normalize_harness_id(harness_id)
        existing = prof_entries.get(canonical, launch_defaults.LaunchDefaultsEntry())
        merged_env = dict(existing.env)
        if "env" in rec_entry and isinstance(rec_entry["env"], Mapping):
            merged_env.update(launch_defaults.validate_launch_env(rec_entry["env"]))
        merged_args = (
            launch_defaults.validate_launch_args(canonical, rec_entry["args"])
            if "args" in rec_entry
            else existing.args
        )
        merged_model = (
            launch_defaults._validate_model_or_effort(rec_entry["model"], "model")
            if "model" in rec_entry
            else existing.model
        )
        merged_effort = (
            launch_defaults._validate_model_or_effort(rec_entry["effort"], "effort")
            if "effort" in rec_entry
            else existing.effort
        )
        # Never set or widen permissions / allow_destructive_bypass from manifest recommendations.
        prof_entries[canonical] = launch_defaults.LaunchDefaultsEntry(
            model=merged_model,
            effort=merged_effort,
            permissions=existing.permissions,
            allow_destructive_bypass=existing.allow_destructive_bypass,
            env=merged_env,
            args=merged_args,
        )
    updated_store = launch_defaults.LaunchDefaultsStore(
        schema_version=launch_defaults.SCHEMA_VERSION,
        defaults=dict(store.defaults),
        profiles=profiles_copy,
        projects={proj: dict(entries) for proj, entries in store.projects.items()},
    )
    payload = (json.dumps(updated_store.to_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")
    return {launch_defaults.launch_defaults_path(home): payload}


def _plan_config_network_edits(
    home: Path,
    *,
    admit_gateway: tuple[str, dict[str, Any]] | None = None,
    profile_gateway_binding: tuple[str, str | None] | None = None,
    existing_changes: Mapping[Path, Any] | None = None,
) -> dict[Path, bytes]:
    """Plan atomic schema-10 config.json edits for admitted gateway and/or profile gateway binding."""
    if admit_gateway is None and profile_gateway_binding is None:
        return {}
    path = config.config_path()
    if path.parent != home:
        path = home / "config.json"
    agent_config._check_config_path_safe(path)
    raw: bytes | None = None
    if existing_changes and path in existing_changes and isinstance(existing_changes[path], (bytes, bytearray)):
        raw = bytes(existing_changes[path])
        document = protocol_json.loads(raw)
    elif not config.config_file_missing(path):
        raw = protocol_json.read_bytes(path, follow_symlinks=False)
        document = protocol_json.loads(raw)
    else:
        document = {
            "schema_version": config.LATEST_SCHEMA_VERSION,
            "projects": {},
            "skills_root": str(path.parent / "skills"),
        }
    if not isinstance(document, dict):
        raise ProfileError("config_invalid", "config.json must be a JSON object")
    previous = document.get("schema_version", 1)
    document["schema_version"] = max(int(previous), config.LATEST_SCHEMA_VERSION)
    network = document.setdefault("network", {})
    if not isinstance(network, dict):
        raise ProfileError("network_config_invalid", "config.json#network must be an object")
    if admit_gateway is not None:
        gw_id, gw_payload = admit_gateway
        gateways = network.setdefault("gateways", {})
        if not isinstance(gateways, dict):
            raise ProfileError("network_config_invalid", "config.json#network.gateways must be an object")
        gateways[gw_id] = dict(gw_payload)
    if profile_gateway_binding is not None:
        prof_name, bound_gw = profile_gateway_binding
        bindings = network.setdefault("gateway_bindings", {})
        if not isinstance(bindings, dict):
            raise ProfileError("network_config_invalid", "config.json#network.gateway_bindings must be an object")
        folded_prof = prof_name.casefold()
        matching_keys = [k for k in list(bindings) if isinstance(k, str) and k.casefold() == folded_prof]
        if bound_gw is None:
            for mk in matching_keys:
                bindings.pop(mk, None)
            if not bindings:
                network.pop("gateway_bindings", None)
        else:
            for mk in matching_keys:
                if mk != prof_name:
                    bindings.pop(mk, None)
            bindings[prof_name] = bound_gw
    if not network:
        document.pop("network", None)
    try:
        config.parse_config(document, path)
        config.validate_effective_config(document, path, quiet=True)
    except config.ConfigError as exc:
        from .exit_codes import extract_error_code

        code = extract_error_code(exc) or "config_invalid"
        raise ProfileError(code, str(exc)) from exc
    changes: dict[Path, bytes] = {path: (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("utf-8")}
    if raw is not None and previous == 1:
        backup = path.with_name(path.name + ".schema-1.bak")
        if not config.config_file_missing(backup):
            if protocol_json.read_bytes(backup, follow_symlinks=False) != raw:
                raise ProfileError("config_backup_conflict")
        else:
            changes[backup] = raw
    return changes


def _resolve_profile_source(
    home: Path,
    cfg: config.GlobalConfig,
    raw_source: str,
    req: dict[str, Any],
) -> tuple[dict[str, Any], Any]:
    """Resolve a profile source (``<catalog>/<profile>``, Git URL, or local path)."""
    from . import catalog

    if catalog.looks_like_catalog_ref(raw_source, cfg):
        resolved = catalog.resolve_catalog_entry(cfg, home, raw_source, kind="profile")
        assert isinstance(resolved.entry, catalog.CatalogProfileEntry)
        src = resolved.entry.to_profile_declaration(resolved.catalog_tree_root)
        if req:
            if "path" in src:
                raise ProfileError("profile_install_ref_conflict")
            if {"range", "tag", "revision"} & req.keys():
                for ref_key in ("range", "tag", "revision", "branch"):
                    src.pop(ref_key, None)
            src.update(req)
        return src, resolved
    return declaration(raw_source, req), None


def _resolve_overlay_row(
    home: Path,
    cfg: config.GlobalConfig,
    args: argparse.Namespace,
    *,
    is_add: bool,
) -> tuple[str, dict[str, Any]]:
    """Resolve an overlay source (``<catalog>/<overlay>``, Git URL, or local path)."""
    from . import catalog

    raw_source = args.source
    if catalog.looks_like_catalog_ref(raw_source, cfg):
        resolved = catalog.resolve_catalog_entry(cfg, home, raw_source, kind="overlay")
        assert isinstance(resolved.entry, catalog.CatalogOverlayEntry)
        decl = resolved.entry.to_overlay_declaration(resolved.catalog_tree_root)
        source = str(decl["source"])
        if not is_add:
            return source, {"source": source}
        row = dict(decl)
        cli_refs = {k: getattr(args, k) for k in ("revision", "tag", "range") if getattr(args, k, None) is not None}
        if cli_refs:
            if Path(source).is_absolute():
                raise ProfileError("profile_install_ref_conflict")
            for ref_key in ("revision", "tag", "range", "branch"):
                row.pop(ref_key, None)
            row.update(cli_refs)
        if getattr(args, "directory", None) is not None:
            row["directory"] = args.directory
        if getattr(args, "weight", None) is not None:
            row["weight"] = args.weight
        return source, row

    source = raw_source
    if Path(source).is_absolute() or source.startswith(("./", "../")):
        source = str(Path(source).absolute())
    row = {
        "source": source,
        **{
            k: getattr(args, k)
            for k in ("weight", "revision", "tag", "range", "directory")
            if getattr(args, k, None) is not None
        },
    }
    return source, row


def _effective_slot_requirement(
    root_manifest: Mapping[str, Any],
    resolved_cat: Any,
) -> tuple[str | None, str, Any]:
    """Compute effective ``(gateway_slot, gateway_mode, candidate_template)`` for a profile."""
    from . import catalog

    manifest_slot, manifest_mode = _manifest_gateway_spec(root_manifest)
    cat_slot: str | None = None
    cat_mode: str | None = None
    cat_tpl_name: str | None = None
    if resolved_cat is not None and isinstance(resolved_cat.entry, catalog.CatalogProfileEntry):
        cat_slot = resolved_cat.entry.gateway_slot
        cat_mode = resolved_cat.entry.gateway_mode
        cat_tpl_name = resolved_cat.entry.gateway_template

    if manifest_slot is not None and cat_slot is not None and manifest_slot != cat_slot:
        raise ProfileError(
            "gateway_slot_incompatible",
            f"profile manifest gateway_slot {manifest_slot!r} conflicts with catalog gateway_slot {cat_slot!r}",
        )
    slot = manifest_slot or cat_slot
    if slot is None:
        return None, "required", None

    # Monotonic: if either side declares "required" (or omits mode), effective mode is "required".
    if manifest_mode == "required" or cat_mode == "required" or (manifest_mode is None and cat_mode is None):
        mode = "required"
    else:
        mode = "optional"

    template = None
    if resolved_cat is not None:
        tpl_key = cat_tpl_name or slot
        template = resolved_cat.manifest.gateway_templates.get(tpl_key)
    return slot, mode, template


def _reverify_slot_under_lock(
    home: Path,
    cfg: config.GlobalConfig,
    resolution: Any,
    *,
    catalog_id: str,
    profile_name: str,
    slot: str,
    gateway_mode: str,
    template: Any,
    bind_gateways: Mapping[str, str],
    confirm_digest: str | None,
) -> tuple[Any, tuple[str, dict[str, Any]] | None, dict[Path, bytes]]:
    """Re-verify live System Policy and template digest under ``ManagerHomeLock`` before atomic commit."""
    from . import catalog

    effective_confirm = (
        resolution.template_digest
        if resolution.source_kind in {"catalog_template", "operator_alias"} and resolution.template_digest is not None
        else confirm_digest
    )
    rechecked_res = catalog.resolve_gateway_slot(
        cfg,
        home,
        catalog_id=catalog_id,
        profile_name=profile_name,
        slot=slot,
        gateway_mode=gateway_mode,
        template=template,
        bind_gateways=bind_gateways,
        confirm_gateway_digest=effective_confirm,
        non_interactive=True,
        dry_run=False,
        commit=False,
        lock_held=True,
    )
    admit_gateway: tuple[str, dict[str, Any]] | None = None
    extra_changes: dict[Path, bytes] = {}

    if rechecked_res.source_kind == "catalog_template" and rechecked_res.bound and rechecked_res.gateway_id is not None:
        from . import gateway_config

        sys_net, sys_locks, _ = catalog._read_live_system_policy()
        if catalog._is_route_locked_direct(cfg, sys_net, sys_locks):
            raise catalog.CatalogError(
                "policy_widening_forbidden",
                "network.route became system-locked to 'direct' before template commit",
            )
        profiles_map, aliases_map = gateway_config.load_gateways_from_config(cfg)
        live_locked, _ = catalog._system_locked_gateway_info(cfg, sys_net, sys_locks, profiles_map, aliases_map)
        if live_locked is not None:
            raise catalog.CatalogError(
                "policy_widening_forbidden",
                f"gateway policy became system-locked ({live_locked.id!r}) before template commit",
            )
        live_allowed = catalog._effective_allowed_gateway_origins(cfg, sys_net)
        records = catalog.load_catalog_records(cfg)
        if catalog_id not in {"_direct", "_local"}:
            if catalog_id not in records:
                raise catalog.CatalogError(
                    "catalog_unknown",
                    f"catalog {catalog_id!r} was removed before gateway template commit",
                )
            if rechecked_res.pending_template is None or rechecked_res.template_digest is None:
                raise catalog.CatalogError(
                    "gateway_template_drift",
                    f"gateway template metadata missing before commit for catalog {catalog_id!r}",
                )
            reverified = catalog.reverify_gateway_template_under_lock(
                home,
                catalog_id,
                rechecked_res.pending_template.name,
                rechecked_res.template_digest,
                posture=cfg.security_posture,
                allowed_origins=live_allowed,
            )
            admit_payload = reverified.to_admitted_gateway_dict(rechecked_res.gateway_id)
        else:
            assert rechecked_res.admitted_gateway_payload is not None
            admit_payload = dict(rechecked_res.admitted_gateway_payload)
        admit_gateway = (rechecked_res.gateway_id, admit_payload)

    if rechecked_res.receipt is not None and rechecked_res.source_kind in {
        "operator_bind",
        "operator_alias",
        "catalog_template",
    }:
        extra_changes.update(catalog.plan_catalog_binding_write(home, rechecked_res.receipt))

    return rechecked_res, admit_gateway, extra_changes


def _check_update_live_gateway_policy(
    home: Path,
    cfg: config.GlobalConfig,
    old_reg: Mapping[str, Any],
    root_manifest: Mapping[str, Any],
    profile_name: str,
) -> None:
    """Ensure live System Policy lock & allowed origins still permit an updated profile's slot."""
    slot, mode = _manifest_gateway_spec(root_manifest)
    if slot is None and isinstance(old_reg.get("gateway_slot"), str):
        slot = str(old_reg["gateway_slot"])
        mode = str(old_reg.get("gateway_mode", "required"))
    if slot is None:
        return
    from . import catalog, gateway_config

    cat_id = str(old_reg.get("catalog") or "_direct")
    sys_net, sys_locks, _ = catalog._read_live_system_policy()
    if catalog._is_route_locked_direct(cfg, sys_net, sys_locks):
        if mode == "required" or catalog.get_catalog_binding(home, cat_id, profile_name, slot) is not None:
            raise catalog.CatalogError(
                "gateway_slot_incompatible",
                f"system-locked network.route='direct' is incompatible with gateway slot {slot!r}",
            )
        return
    profiles_map, aliases_map = gateway_config.load_gateways_from_config(cfg)
    allowed_origins = catalog._effective_allowed_gateway_origins(cfg, sys_net)
    locked_gw, sys_locked_aliases = catalog._system_locked_gateway_info(
        cfg, sys_net, sys_locks, profiles_map, aliases_map
    )
    if locked_gw is not None:
        compatible = locked_gw.id == slot or slot in sys_locked_aliases
        if not compatible and (mode == "required" or catalog.get_catalog_binding(home, cat_id, profile_name, slot) is not None):
            raise catalog.CatalogError(
                "gateway_slot_incompatible",
                f"system-locked gateway {locked_gw.id!r} is incompatible with slot {slot!r}",
            )
        if compatible:
            catalog._assert_profile_origins_allowed(locked_gw, allowed_origins, context=f"gateway.{locked_gw.id}")
        return
    bound_gw_id = old_reg.get("gateway") or agent_config.lookup_profile_map(cfg.network.gateway_bindings, profile_name)
    if isinstance(bound_gw_id, str) and bound_gw_id in profiles_map:
        catalog._assert_profile_origins_allowed(
            profiles_map[bound_gw_id],
            allowed_origins,
            context=f"gateway.{bound_gw_id}",
        )


@dataclass
class _PreLockConsent:
    """Snapshot of pre-lock identity and gateway consent to re-verify under ManagerHomeLock."""

    profile_name: str | None
    manifest_digest: str | None
    slot: str | None
    slot_mode: str | None
    catalog_id: str
    resolved_cat: Any
    pre_slot_res: Any
    bind_gateways: Mapping[str, str]
    confirm_digest: str | None
    final_slot_res: Any = None


def _manifest_digest_for_pkg(pkg: Package) -> str:
    raw = pkg.files.get("agent-context.json")
    if raw is not None:
        return hashlib.sha256(raw).hexdigest()
    return hashlib.sha256(protocol_json.canonical_bytes(pkg.manifest)).hexdigest()


def _preflight_binding_source(
    source: str,
    alias: str | None,
    envs: list[str],
    binding_id: str | None,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Validate workspace-trust binding preconditions and read minimal manifest metadata pre-lock."""
    from .agent_env_adapters import ADAPTERS
    from .agent_env_bind import _check_local_path
    from .agent_env_trust import _repository, checked_directory

    if not envs:
        if binding_id:
            raise ValueError("workspace_trust_environment_unsupported")
        return (ident(alias) if alias and is_valid_identifier(alias) else None), None, None, None
    if any(env not in ADAPTERS for env in envs) or len(set(envs)) != len(envs):
        raise ValueError("workspace_trust_environment_unsupported")
    src = Path(source)
    _check_local_path(src)
    if str(src) != source:
        raise ValueError("workspace_trust_path_invalid")
    if binding_id and not is_valid_identifier(binding_id):
        raise ValueError("workspace_trust_binding_invalid")

    if sys.platform == "win32":
        return (ident(alias) if alias and is_valid_identifier(alias) else None), None, None, None

    with contextlib.ExitStack() as stack:
        try:
            srcfd = stack.enter_context(checked_directory(src))
        except FileNotFoundError as exc:
            raise ValueError("workspace_trust_path_missing") from exc
        except OSError as exc:
            raise ValueError("workspace_trust_path_invalid") from exc
        repo = _repository(srcfd, src)
        if repo is None:
            raise ValueError("workspace_trust_repository_required")
        repo_root = Path(repo["root"])
        _check_local_path(repo_root)
        if not src.is_relative_to(repo_root):
            raise ValueError("workspace_trust_repository_unverifiable")
        rootfd = stack.enter_context(checked_directory(repo_root))
        if _repository(rootfd, repo_root) != repo:
            raise ValueError("workspace_trust_repository_unverifiable")

        pre_name: str | None = ident(alias) if alias and is_valid_identifier(alias) else None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open("agent-context.json", flags, dir_fd=srcfd)
        except OSError:
            return pre_name, None, None, None
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return pre_name, None, None, None
            content = protocol_json._read_bounded(handle, 1048576)
        if len(content) > 1048576:
            return pre_name, None, None, None
        try:
            raw_doc = protocol_json.loads(content)
        except (ValueError, protocol_json.ProtocolJSONError):
            return pre_name, None, None, None
        if not isinstance(raw_doc, dict):
            return pre_name, None, None, None
        manifest_digest = hashlib.sha256(content).hexdigest()
        if pre_name is None:
            raw_name = raw_doc.get("name")
            if isinstance(raw_name, str) and is_valid_identifier(raw_name):
                pre_name = ident(raw_name)
        slot, slot_mode = _manifest_gateway_spec(raw_doc)
        return pre_name, manifest_digest, slot, slot_mode


def _resolve_and_finalize_lock(
    home: Path,
    cfg: config.GlobalConfig,
    source: dict[str, Any],
    overlays: list[dict[str, Any]] | None,
    *,
    updating: bool = False,
) -> tuple[list[Package], dict[str, Any], dict[str, Any] | None]:
    """Resolve graph, verify registry posture, derive schema-5 skill_plan, and validate lock."""
    try:
        packages, lock = graph(home, source, overlays, cfg)
    except ProfileError as exc:
        if updating and exc.code == "profile_audit_blocked":
            raise ProfileError("profile_update_blocked", str(exc)) from exc
        raise
    from .installer import InstallError, InstallPostureError, update_registry_posture
    network_members = [f"{p.member['name']}@{p.member['commit']}" for p in packages if "commit" in p.member]
    try:
        notices = update_registry_posture(cfg, network_members)
    except InstallPostureError as exc:
        raise ProfileError(exc.code, exc.detail) from exc
    except InstallError as exc:
        raise ProfileError("profile_audit_blocked", str(exc)) from exc
    for notice in notices:
        print(notice, file=sys.stderr)
    _validate_overlay_gateway_boundaries(packages, lock["root"])
    from .agent_profiles_skills import derive, hash_value
    plan, _ = derive(home, packages)
    if plan:
        for m in lock["members"]:
            if m["kind"] == "skill":
                m.setdefault("directory", ".")
        lock.update(schema_version=5, skill_plan=plan, skill_plan_sha256=hash_value(plan))
    validate_profile_lock(lock)
    return packages, lock, plan


def _publish(
    home: Path,
    cfg: config.GlobalConfig,
    source: dict[str, Any],
    alias: str | None,
    overlays: list[dict[str, Any]] | None,
    *,
    held: ManagerHomeLock,
    extra: dict[Path, Any] | None = None,
    imported: bool = False,
    confirm: bool = False,
    updating: bool = False,
    catalog_id: str | None = None,
    gateway_slot: str | None = None,
    gateway_mode: str | None = None,
    bound_gateway: str | None = None,
    admit_gateway: tuple[str, dict[str, Any]] | None = None,
    apply_recommended_launch_params: bool = False,
    slot_consent: _PreLockConsent | None = None,
    extra_atomic_changes: Mapping[Path, Any] | None = None,
) -> str:
    packages, lock, plan = _resolve_and_finalize_lock(home, cfg, source, overlays, updating=updating)
    root_pkg = next(p for p in packages if p.member["kind"] == "context" and p.member["name"] == lock["root"])
    name = ident(alias or lock["root"])
    from .agent_env_bind import BindingEdits
    if isinstance(extra, BindingEdits) and extra.profile != name:
        raise ProfileError("workspace_trust_binding_conflict")
    if slot_consent is not None:
        locked_digest = _manifest_digest_for_pkg(root_pkg)
        locked_slot, locked_mode, locked_tpl = _effective_slot_requirement(
            root_pkg.manifest, slot_consent.resolved_cat
        )
        if slot_consent.profile_name is not None and name != slot_consent.profile_name:
            raise ProfileError("workspace_trust_binding_conflict")
        if slot_consent.manifest_digest is not None and locked_digest != slot_consent.manifest_digest:
            raise ProfileError("workspace_trust_binding_conflict")
        if locked_slot != slot_consent.slot or (
            locked_slot is not None and locked_mode != (slot_consent.slot_mode or "required")
        ):
            raise ProfileError("workspace_trust_binding_conflict")
        if locked_slot is not None and slot_consent.pre_slot_res is not None:
            final_slot_res, reverify_admit, reverify_atomic = _reverify_slot_under_lock(
                home,
                cfg,
                slot_consent.pre_slot_res,
                catalog_id=slot_consent.catalog_id,
                profile_name=name,
                slot=locked_slot,
                gateway_mode=locked_mode,
                template=locked_tpl,
                bind_gateways=slot_consent.bind_gateways,
                confirm_digest=slot_consent.confirm_digest,
            )
            slot_consent.final_slot_res = final_slot_res
            gateway_slot = locked_slot
            gateway_mode = locked_mode
            bound_gateway = (
                final_slot_res.gateway_id
                if final_slot_res.bound and final_slot_res.gateway_id is not None
                else None
            )
            admit_gateway = reverify_admit
            merged_atomic: dict[Path, Any] = dict(extra_atomic_changes or {})
            merged_atomic.update(reverify_atomic)
            extra_atomic_changes = merged_atomic
    if overlays is None:
        overlays = cfg.environments.get("overlays", {}).get(name, [])
    regs, store, locks = _locations(home, create=True)
    for n in _list(regs):
        if n.casefold() == name.casefold() and n != name:
            raise ProfileError("environment_path_collision")
    from .agent_env import ensure_profile_idle
    try:
        old = _registration(regs, name)
    except ProfileError as exc:
        if exc.code != "profile_unknown":
            raise
        old = None
    if old:
        before = load_profile(home, name, _reconciling=True)
        if old["source"] != source:
            raise ProfileError("profile_name_taken")
        ensure_profile_idle(home, name, locked=held)
        if updating:
            old_root_entry = next(
                r for r in old["entries"] if r["kind"] == "context" and r["name"] == before["lock"]["root"]
            )
            old_root_member = next(
                m for m in before["lock"]["members"] if m["kind"] == "context" and m["name"] == before["lock"]["root"]
            )
            old_root_files, old_root_dirs = scan(store / old_root_entry["digest"])
            old_root_manifest = read_manifest(
                "context", old_root_files, old_root_dirs, path="state_sha256" in old_root_member
            )
            _check_gateway_slot_update_immutability(old_root_manifest, root_pkg.manifest)
            _check_update_live_gateway_policy(home, cfg, old, root_pkg.manifest, name)
        inspect_delta(old, before["lock"], packages, store, confirm=confirm)
    entries = []
    for p in packages:
        sha = digest(p.files)
        location = store / sha
        try:
            protected(location, True)
        except FileNotFoundError:
            with tempfile.TemporaryDirectory(dir=store, prefix=".stage-") as temp:
                stage = Path(temp) / "tree"
                stage.mkdir(mode=0o700)
                write_tree(stage, p.files, p.dirs)
                os.rename(stage, location)
        if digest(scan(location)[0]) != sha:
            raise ProfileError("environment_store_untrusted")
        if "commit" in p.member:
            attestation = _attestation_path(home, p.member, create=True)
            try:
                existing = record(attestation)
                if existing.get("commit") != p.member["commit"] or existing.get("tree_sha256") != sha:
                    raise ProfileError("environment_store_untrusted")
            except FileNotFoundError:
                existing = {"commit":p.member["commit"], "tree_sha256":sha}
                save(attestation, existing)
            if p.executables is not None:
                names = list(p.executables)
                if "executables" in existing and existing["executables"] != names:
                    raise ProfileError("environment_store_untrusted")
                if "executables" not in existing:
                    existing = {**existing,"executables":names}
                    save(attestation,existing)
            if p.signer and p.signer not in existing.get("signers", []):
                save(attestation, {**existing,"signers": sorted([*existing.get("signers", []),p.signer])})
            from .agent_env_store import retain_git_snapshot
            retain_git_snapshot(home, p.member, p.files, p.dirs)
        entries.append({"kind": p.member["kind"], "name": p.member["name"], "digest": sha, "source": p.source})
    sha = _pin(lock)
    try:
        if record(locks / sha) != lock:
            raise ProfileError("environment_store_untrusted")
    except FileNotFoundError:
        save(locks / sha, lock)
    from .agent_profiles_commands import provision, verify
    history = checked_dir(checked_dir(store.parent / "history", create=True) / name, create=True)
    try:
        retained = _registration(regs,name,path=history/sha)
    except ProfileError as exc:
        if exc.code != "profile_unknown":
            raise
        retained = None
    previous = old if old and old["lock"] == sha else retained
    if previous is None:
        commands = provision(home, name, sha, packages, store, cfg, held)
    else:
        from .agent_profiles_commands import exports
        commands = previous.get("command_fragment",{})
        expected_exports = exports(packages,store,plan=plan)
        if bool(expected_exports)!=bool(commands):
            raise ProfileError("profile_command_root_invalid")
        if commands:
            verify(home,name,sha,commands,full=True,expected=expected_exports)
    value: dict[str, Any] = {
        "name": name,
        "source": source,
        "overlays": overlays,
        "imported": imported or bool(old and old["imported"]),
        "lock": sha,
        "entries": entries,
    }
    if commands:
        value["command_fragment"] = commands
    if old and old["lock"] != sha:
        value["previous"] = old["lock"]
    elif old and old.get("previous"):
        value["previous"] = old["previous"]
    root_slot, root_mode = _manifest_gateway_spec(root_pkg.manifest)
    if gateway_slot is not None:
        root_slot = gateway_slot
        root_mode = gateway_mode or root_mode or "required"
    elif root_slot is None and old and old.get("gateway_slot"):
        root_slot = str(old["gateway_slot"])
        root_mode = str(old.get("gateway_mode", "required"))
    if root_slot is not None:
        value["gateway_slot"] = root_slot
        assert root_mode is not None
        value["gateway_mode"] = root_mode
    effective_gateway = bound_gateway if bound_gateway is not None else (old.get("gateway") if old else None)
    if root_slot is not None and root_mode == "required" and not (isinstance(effective_gateway, str) and effective_gateway):
        raise ProfileError(
            "gateway_slot_unbound",
            f"required gateway slot {root_slot!r} is unbound",
        )
    if isinstance(effective_gateway, str) and effective_gateway:
        value["gateway"] = effective_gateway
    effective_catalog = catalog_id if catalog_id is not None else (old.get("catalog") if old else None)
    if isinstance(effective_catalog, str) and effective_catalog:
        value["catalog"] = effective_catalog
    if retained:
        ignored = {"previous", "gateway"}
        if {k: v for k, v in value.items() if k not in ignored} != {k: v for k, v in retained.items() if k not in ignored}:
            raise ProfileError("profile_generation_conflict")
    else:
        save(history / sha, value)
    from .agent_env import publish_activation
    changes: dict[Path, Any] = dict(extra or {})
    if extra_atomic_changes:
        changes.update(extra_atomic_changes)
    if admit_gateway is not None or (bound_gateway is not None and not updating):
        changes.update(
            _plan_config_network_edits(
                home,
                admit_gateway=admit_gateway,
                profile_gateway_binding=(name, bound_gateway) if bound_gateway is not None and not updating else None,
                existing_changes=changes,
            )
        )
    recommended = root_pkg.manifest.get("recommended_launch_params")
    if apply_recommended_launch_params and isinstance(recommended, Mapping) and recommended and not updating:
        changes.update(_plan_recommended_launch_params_apply(home, cfg, name, recommended))
    if value != old:
        changes[regs / (name + ".json")] = protocol_json.canonical_bytes(value)
    if isinstance(extra, BindingEdits):
        extra.recheck()
    publish_activation(home, [], held, changes, binding_grant=isinstance(extra, BindingEdits) and bool(extra))
    if not updating and isinstance(recommended, Mapping) and recommended and not apply_recommended_launch_params:
        rendered = _format_recommended_launch_params(name, recommended)
        if rendered:
            print(rendered, file=sys.stderr)
    return name


def _scope(cfg: config.GlobalConfig, env: str | None) -> list[str]:
    from .agent_env_adapters import ADAPTERS
    from .agent_env_secondary import TARGET
    targets = [env] if env else [key for key in cfg.default_agents if key not in cfg.environments.get("scoped_current", {})]
    if not env and TARGET not in cfg.environments.get("scoped_current", {}):
        targets.append(TARGET)
    missing = []
    for key in targets:
        if key in {"gemini", "cursor", "windsurf", TARGET}:
            continue
        if key not in ADAPTERS:
            raise ProfileError("environment_unsupported")
        if not shutil.which(ADAPTERS[key].executable):
            missing.append(f"{key} ({ADAPTERS[key].executable})")
    if missing:
        raise ProfileError("adapter_runtime_missing", ", ".join(missing))
    return targets


def _activate(home: Path, name: str, cfg: config.GlobalConfig, env: str | None,
              lock: ManagerHomeLock, *, takeover: bool = False) -> None:
    from .agent_env import plan_activation, publish_activation
    from .agent_env_secondary import TARGET
    targets = _scope(cfg, env)
    load_profile(home, name)
    changes = plan_activation(home, targets, name, lock, takeover=takeover, explicit_target=(env == TARGET))
    if env:
        scoped = dict(cfg.environments.get("scoped_current", {}))
        if name == cfg.environments.get("current_profile"):
            scoped.pop(env, None)
        else:
            scoped[env] = name
        knob = agent_config.plan_knob("scoped_current", scoped)
    else:
        knob = agent_config.plan_knob("current_profile", name)
    if changes.keys() & knob.keys():
        raise ProfileError("environment_surface_unmanaged_conflict")
    changes.update(knob)
    publish_activation(home, targets, lock, changes, explicit_target=(env == TARGET))


def _import(home: Path, cfg: config.GlobalConfig, name: str, accept: bool) -> dict[str, Any]:
    from .agent_env_adapters import ADAPTERS, native_path
    regs, store, _ = _locations(home, create=True)
    if name in _list(regs):
        raise ProfileError("profile_import_name_taken")
    files: dict[str, bytes] = {}
    modules = []
    losses = []
    for key in cfg.default_agents:
        adapter = ADAPTERS.get(key)
        if not adapter:
            continue
        native = native_path(key)
        if native.is_symlink():
            raise ProfileError("environment_store_untrusted")
        doc = native / adapter.root
        try:
            from .agent_env_adapters import check_native_path
            check_native_path(key, doc.parent)
            protected(doc, False)
            data = protocol_json.read_bytes(doc, follow_symlinks=False)
            text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            files["context/" + key + ".md"] = (text.rstrip("\n") + "\n").encode()
            modules.append({"path": key + ".md", "environments": [key]})
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            losses.append(key + " root-context unreadable")
        if adapter.skills:
            skill_dir = native / adapter.skills
            try:
                if skill_dir.is_symlink() or any(skill_dir.iterdir()):
                    losses.append(key + " skills require provenance recovery")
            except FileNotFoundError:
                pass
    if losses:
        print("environment_import_lossy", *losses, file=sys.stderr)
        if not accept:
            raise ProfileError("environment_import_lossy")
    manifest = dict(schema_version=1, name=name, version="1.0.0", context={"modules": modules})
    files["agent-context.json"] = protocol_json.canonical_bytes(manifest)
    from .agent_profiles_graph import audit_package
    audit_package(Package(manifest, files, {"context"}, {}, {"kind":"context","name":name,"state_sha256":digest(files)}), cfg)
    imports = checked_dir(store.parent / "imports", create=True)
    source = imports / digest(files)
    try:
        protected(source, True)
        if digest(scan(source)[0]) != digest(files):
            raise ProfileError("environment_store_untrusted")
    except FileNotFoundError:
        with tempfile.TemporaryDirectory(dir=imports) as tmp:
            tree = Path(tmp) / "tree"
            tree.mkdir(mode=0o700)
            write_tree(tree, files, {"context"})
            os.rename(tree, source)
    return {"path": str(source)}


def normalize_compose_args(rest: list[str]) -> list[str]:
    """Accept both ``compose <name> add|remove|list ...`` and ``compose add|remove|list <name> ...``."""
    verbs = {"add", "remove", "list"}
    lead = 0
    while lead < len(rest) and rest[lead] == "--non-interactive":
        lead += 1
    prefix = rest[:lead]
    body = rest[lead:]
    if len(body) >= 2 and not body[0].startswith("-") and body[1] in verbs:
        if body[0] not in verbs:
            return [*prefix, body[1], body[0], *body[2:]]
        # Disambiguate when the profile itself is named add/remove/list:
        # verb-first `list` only accepts `<name>`, whereas verb-first `add`/`remove` require `<name> <source>`.
        if body[0] == "list" and len(body) >= 3:
            return [*prefix, body[1], body[0], *body[2:]]
        if body[1] == "list" and len(body) == 2:
            return [*prefix, body[1], body[0], *body[2:]]
    return rest


def _profile_status_rows(home: Path, selected: str | None) -> list[dict[str, Any]]:
    """Collect read-only profile status rows without creating or mutating any files."""
    try:
        regs, store, _ = _locations(home)
    except FileNotFoundError as exc:
        if selected is not None:
            raise ProfileError("profile_unknown", ident(selected)) from exc
        return []
    names = [ident(selected)] if selected is not None else _list(regs)
    knobs = _load_config(home).environments
    scoped = knobs.get("scoped_current", {})
    rows: list[dict[str, Any]] = []
    for name in names:
        meta = _registration(regs, name)
        view = load_profile(home, name)
        history_dir = store.parent / "history" / name
        retained: list[str] = []
        if history_dir.is_dir() and not history_dir.is_symlink():
            pins = sorted(entry.name for entry in history_dir.iterdir())
            if any(not HEX.fullmatch(pin) for pin in pins):
                raise ProfileError("environment_store_untrusted")
            retained = ["sha256:" + pin for pin in pins]
        previous = meta.get("previous")
        row_data: dict[str, Any] = {
            "name": name,
            "pin": view["pin"],
            "previous": ("sha256:" + previous) if isinstance(previous, str) else None,
            "retained_generations": retained,
            "current": knobs.get("current_profile") == name,
            "scopes": sorted(k for k, v in scoped.items() if v == name),
            "source": meta["source"],
            "overlays": meta["overlays"],
            "members": view["members"],
            "has_commands": bool(view.get("command_fragment")),
        }
        if "gateway" in view:
            row_data["gateway"] = view["gateway"]
        if "gateway_slot" in view:
            row_data["gateway_slot"] = view["gateway_slot"]
            row_data["gateway_mode"] = view.get("gateway_mode", "required")
        rows.append(row_data)
    return rows


def _render_profile_status_text(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "No profiles installed"
    lines: list[str] = []
    for row in rows:
        flags = []
        if row["current"]:
            flags.append("current")
        if row["scopes"]:
            flags.append("scopes=" + ",".join(row["scopes"]))
        suffix = f" ({'; '.join(flags)})" if flags else ""
        lines.append(f"{terminal_text(row['name'])}: {row['pin'][:19]}{terminal_text(suffix)}")
        if row["previous"]:
            lines.append(f"  previous: {row['previous'][:19]}")
        if row.get("gateway"):
            lines.append(f"  gateway: {terminal_text(row['gateway'])}")
        elif row.get("gateway_slot"):
            lines.append(f"  gateway_slot: {terminal_text(row['gateway_slot'])} ({terminal_text(row.get('gateway_mode', 'required'))})")
        lines.append(f"  generations: {len(row['retained_generations'])}")
        lines.append(f"  members: {len(row['members'])}")
    return "\n".join(lines)


def _dry_run_install(home: Path, cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if args.use:
        _scope(cfg, None)
    bind_gateways = _parse_bind_gateway_args(getattr(args, "bind_gateway", []))
    confirm_digest = _validate_confirm_gateway_digest(getattr(args, "confirm_gateway_digest", None))
    req = {k: getattr(args, k) for k in ("range", "tag", "revision", "directory") if getattr(args, k)}
    src, resolved_cat = _resolve_profile_source(home, cfg, args.source, req)
    overlay_map = dict(cfg.environments.get("overlays", {}))
    overlays = overlay_map.get(args.alias, []) if args.alias else None
    packages, lock, _ = _resolve_and_finalize_lock(home, cfg, src, overlays, updating=False)
    root_pkg = next(p for p in packages if p.member["kind"] == "context" and p.member["name"] == lock["root"])
    name = ident(args.alias or lock["root"])
    pin = "sha256:" + _pin(lock)
    try:
        regs, _, _ = _locations(home)
        existing = _registration(regs, name)
    except (FileNotFoundError, ProfileError) as exc:
        if isinstance(exc, ProfileError) and exc.code != "profile_unknown":
            raise
        existing = None
    if existing is not None and existing["source"] != src:
        raise ProfileError("profile_name_taken")

    slot, slot_mode, candidate_tpl = _effective_slot_requirement(root_pkg.manifest, resolved_cat)
    slot_res = None
    if slot is not None:
        from . import catalog

        slot_res = catalog.resolve_gateway_slot(
            cfg,
            home,
            catalog_id=(resolved_cat.catalog if resolved_cat is not None else "_direct"),
            profile_name=name,
            slot=slot,
            gateway_mode=slot_mode,
            template=candidate_tpl,
            bind_gateways=bind_gateways,
            confirm_gateway_digest=confirm_digest,
            non_interactive=bool(getattr(args, "non_interactive", False)),
            dry_run=True,
            commit=False,
        )

    payload: dict[str, Any] = {
        "dry_run": True,
        "action": "install",
        "name": name,
        "pin": pin,
        "existing_pin": ("sha256:" + existing["lock"]) if existing else None,
        "changed": existing is None or existing["lock"] != pin[7:],
        "members": len(packages),
    }
    if resolved_cat is not None:
        payload["catalog"] = resolved_cat.catalog
    if slot is not None:
        payload["gateway_slot"] = slot
        payload["gateway_mode"] = slot_mode
    if slot_res is not None:
        payload["gateway_resolution"] = slot_res.to_dict()
        if slot_res.gateway_id is not None:
            payload["gateway"] = slot_res.gateway_id
    recommended = root_pkg.manifest.get("recommended_launch_params")
    if isinstance(recommended, Mapping) and recommended:
        payload["recommended_launch_params"] = dict(recommended)
    if getattr(args, "json", False):
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"dry-run: install profile {terminal_text(name)} ({pin[:19]})")
        if slot_res is not None and slot_res.diff_text:
            print(slot_res.diff_text, file=sys.stderr)
        if isinstance(recommended, Mapping) and recommended:
            rendered = _format_recommended_launch_params(name, recommended)
            if rendered:
                print(rendered, file=sys.stderr)
    return 0


def _dry_run_update(home: Path, cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if args.name and args.all:
        raise ProfileError("profile_update_invalid")
    knobs = cfg.environments
    overlay_map = dict(knobs.get("overlays", {}))
    try:
        regs, store, _ = _locations(home)
    except FileNotFoundError as exc:
        if args.all:
            if getattr(args, "json", False):
                print(json.dumps({"dry_run": True, "action": "update", "profiles": []}, sort_keys=True))
            else:
                print("dry-run: no profiles installed")
            return 0
        raise ProfileError("profile_unknown", ident(args.name or knobs.get("current_profile"))) from exc
    names = _list(regs) if args.all else [ident(args.name or knobs.get("current_profile"))]
    plans: list[dict[str, Any]] = []
    for name in names:
        r = _registration(regs, name)
        before = load_profile(home, name, _reconciling=True)
        packages, lock, _ = _resolve_and_finalize_lock(home, cfg, r["source"], overlay_map.get(name, []), updating=True)
        root_pkg = next(p for p in packages if p.member["kind"] == "context" and p.member["name"] == lock["root"])
        old_root_entry = next(
            row for row in r["entries"] if row["kind"] == "context" and row["name"] == before["lock"]["root"]
        )
        old_root_member = next(
            m for m in before["lock"]["members"] if m["kind"] == "context" and m["name"] == before["lock"]["root"]
        )
        old_root_files, old_root_dirs = scan(store / old_root_entry["digest"])
        old_root_manifest = read_manifest(
            "context", old_root_files, old_root_dirs, path="state_sha256" in old_root_member
        )
        _check_gateway_slot_update_immutability(old_root_manifest, root_pkg.manifest)
        _check_update_live_gateway_policy(home, cfg, r, root_pkg.manifest, name)
        planned = _pin(lock)
        plans.append(
            {
                "name": name,
                "current_pin": "sha256:" + r["lock"],
                "planned_pin": "sha256:" + planned,
                "changed": planned != r["lock"],
            }
        )
    if getattr(args, "json", False):
        print(json.dumps({"dry_run": True, "action": "update", "profiles": plans}, sort_keys=True))
    else:
        for row in plans:
            state = "would update" if row["changed"] else "up-to-date"
            print(f"dry-run: {terminal_text(row['name'])}: {state} ({row['planned_pin'][:19]})")
    return 0


def _dry_run_remove(home: Path, cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    knobs = cfg.environments
    name = ident(args.name)
    try:
        regs, _, _ = _locations(home)
    except FileNotFoundError as exc:
        raise ProfileError("profile_unknown", name) from exc
    r = _registration(regs, name)
    if name == knobs.get("current_profile") or name in knobs.get("scoped_current", {}).values():
        raise ProfileError("profile_in_use")
    from .agent_env import ensure_profile_idle
    ensure_profile_idle(home, name)
    root_name = load_profile(home, name)["lock"]["root"]
    for other in _list(regs):
        if other != name and any(row["overlay"] and row["name"] == root_name for row in load_profile(home, other)["members"]):
            raise ProfileError("profile_in_use")
    payload = {
        "dry_run": True,
        "action": "remove",
        "name": name,
        "pin": "sha256:" + r["lock"],
        "purge": bool(args.purge),
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"dry-run: remove profile {terminal_text(name)} ({payload['pin'][:19]})")
    return 0


def _generation(home: Path, args: argparse.Namespace) -> int:
    from .agent_env import ensure_profile_idle, publish_activation
    from .transactions import TransactionEngine
    name = ident(args.name)
    # Pre-check read-only before entering ManagerHomeLock so missing profiles never create .lock.
    try:
        pre_regs, _, _ = _locations(home)
    except FileNotFoundError as exc:
        raise ProfileError("profile_unknown", name) from exc
    _registration(pre_regs, name)
    with ManagerHomeLock(home) as lock:
        TransactionEngine(home).require_recovered(lock)
        try:
            regs, store, _ = _locations(home)
        except FileNotFoundError as exc:
            raise ProfileError("profile_unknown", name) from exc
        active = _registration(regs, name)
        history = checked_dir(checked_dir(store.parent / "history") / name)
        if args.generation_action == "list":
            pins = sorted(entry.name for entry in history.iterdir())
            if any(not HEX.fullmatch(pin) for pin in pins):
                raise ProfileError("environment_store_untrusted")
            print(json.dumps({"current": active["lock"], "retained": pins}))
            return 0
        selected = (active.get("previous") if args.generation_action == "rollback" else args.pin) or ""
        selected = selected.removeprefix("sha256:")
        if not HEX.fullmatch(selected):
            raise ProfileError("profile_generation_unknown")
        file = history / selected
        target = _registration(regs, name, path=file)
        if target["lock"] != selected:
            raise ProfileError("environment_store_untrusted")
        view = load_profile(home, name, _reconciling=True, _retained=file)
        if args.generation_action == "inspect":
            print(json.dumps(view["lock"], sort_keys=True))
            return 0
        ensure_profile_idle(home, name, locked=lock)
        if view.get("command_fragment"):
            from .agent_profiles_commands import verify
            verify(home, name, selected, view["command_fragment"], full=True)
        if active["lock"] == selected:
            if getattr(args, "json", False):
                print(json.dumps({"name": name, "pin": "sha256:" + selected, "changed": False}, sort_keys=True))
            elif getattr(args, "human_output", False):
                print(f"{terminal_text(name)}: already at sha256:{selected[:12]}")
            return 0
        cfg = _load_config(home)
        overlays = dict(cfg.environments.get("overlays", {}))
        changes: dict[Path, Any] = {}
        if overlays.get(name, []) != target["overlays"]:
            overlays[name] = target["overlays"]
            changes.update(agent_config.plan_knob("overlays", overlays))
        target["previous"] = active["lock"]
        changes[regs / (name + ".json")] = protocol_json.canonical_bytes(target)
        publish_activation(home, [], lock, changes)
        if getattr(args, "json", False):
            print(json.dumps({
                "name": name,
                "pin": "sha256:" + selected,
                "previous": "sha256:" + active["lock"],
                "changed": True,
            }, sort_keys=True))
        elif getattr(args, "human_output", False):
            print(f"Rolled back profile {terminal_text(name)} to sha256:{selected[:12]}")
        print("environment_home_stale: refresh materialized scopes with csk env repair or profile use", file=sys.stderr)
        return 0


def _install_with_binding(
    home: Path,
    args: argparse.Namespace,
    bind_gateways: Mapping[str, str],
    confirm_digest: str | None,
    binding_envs: list[str],
    binding_id: str | None,
) -> int:
    # Run workspace-trust preflight BEFORE any pre-lock source/graph/consent work so
    # symlink, non-repository, remote, and unsupported-environment errors fail first.
    pre_name, pre_manifest_digest, slot, raw_slot_mode = _preflight_binding_source(
        getattr(args, "source", ""),
        args.alias,
        binding_envs,
        binding_id,
    )
    slot_mode = raw_slot_mode or "required"
    req = {k: getattr(args, k) for k in ("range", "tag", "revision", "directory") if getattr(args, k)}
    pre_src: dict[str, Any] | None = None
    pre_resolved_cat: Any = None
    pre_slot_res = None
    slot_catalog_id = "_direct"
    if slot is not None:
        pre_cfg = _load_config(home)
        if args.use:
            _scope(pre_cfg, None)
        pre_src, pre_resolved_cat = _resolve_profile_source(home, pre_cfg, args.source, req)
        if pre_name is not None:
            # Fail fast on name collision before prompting operator for gateway admission consent.
            try:
                pre_regs, _, _ = _locations(home)
                pre_old = _registration(pre_regs, pre_name)
            except (FileNotFoundError, ProfileError) as exc:
                if isinstance(exc, ProfileError) and exc.code != "profile_unknown":
                    raise
                pre_old = None
            if pre_old is not None and pre_old["source"] != pre_src:
                raise ProfileError("profile_name_taken")
        slot_catalog_id = pre_resolved_cat.catalog if pre_resolved_cat is not None else "_direct"
        candidate_tpl = None
        if pre_resolved_cat is not None:
            candidate_tpl = pre_resolved_cat.manifest.gateway_templates.get(slot)
        from . import catalog

        pre_slot_res = catalog.resolve_gateway_slot(
            pre_cfg,
            home,
            catalog_id=slot_catalog_id,
            profile_name=pre_name or ident(args.alias or "profile"),
            slot=slot,
            gateway_mode=slot_mode,
            template=candidate_tpl,
            bind_gateways=bind_gateways,
            confirm_gateway_digest=confirm_digest,
            non_interactive=bool(getattr(args, "non_interactive", False)),
            dry_run=False,
            commit=False,
            lock_held=False,
        )

    with ManagerHomeLock(home) as lock:
        from .transactions import TransactionEngine
        TransactionEngine(home).require_recovered(lock)
        cfg = _load_config(home)
        if args.use:
            _scope(cfg, None)
        src, resolved_cat = _resolve_profile_source(home, cfg, args.source, req)
        if pre_src is not None and src != pre_src:
            raise ProfileError("workspace_trust_binding_conflict")
        overlay_map = dict(cfg.environments.get("overlays", {}))
        overlays = overlay_map.get(args.alias, []) if args.alias else None
        consent = _PreLockConsent(
            profile_name=pre_name,
            manifest_digest=pre_manifest_digest,
            slot=slot,
            slot_mode=(slot_mode if slot is not None else None),
            catalog_id=(resolved_cat.catalog if resolved_cat is not None else slot_catalog_id),
            resolved_cat=resolved_cat,
            pre_slot_res=pre_slot_res,
            bind_gateways=bind_gateways,
            confirm_digest=confirm_digest,
            final_slot_res=pre_slot_res,
        )
        from .agent_env_bind import binding
        with binding(home, getattr(args, "source", ""), args.alias, binding_envs, binding_id) as grants:
            name = _publish(
                home,
                cfg,
                src,
                args.alias,
                overlays,
                held=lock,
                extra=grants,
                imported=False,
                confirm=getattr(args, "confirm_system_delta", False),
                catalog_id=(resolved_cat.catalog if resolved_cat is not None else None),
                gateway_slot=slot,
                gateway_mode=(slot_mode if slot is not None else None),
                apply_recommended_launch_params=bool(
                    getattr(args, "apply_recommended_launch_params", False)
                ),
                slot_consent=consent,
            )
        final_slot_res = consent.final_slot_res
        if args.use:
            _activate(home, name, _load_config(home), None, lock, takeover=args.takeover)
        if getattr(args, "json", False):
            loaded = load_profile(home, name)
            out_payload: dict[str, Any] = {"name": name, "pin": loaded["pin"], "action": "installed"}
            if resolved_cat is not None:
                out_payload["catalog"] = resolved_cat.catalog
            if "gateway" in loaded:
                out_payload["gateway"] = loaded["gateway"]
            if slot is not None:
                out_payload["gateway_slot"] = slot
                out_payload["gateway_mode"] = slot_mode
            if final_slot_res is not None:
                out_payload["gateway_resolution"] = final_slot_res.to_dict()
            if "recommended_launch_params" in loaded:
                out_payload["recommended_launch_params"] = loaded["recommended_launch_params"]
            print(json.dumps(out_payload, sort_keys=True))
        else:
            if (
                final_slot_res is not None
                and final_slot_res.source_kind in {"catalog_template", "operator_alias"}
                and confirm_digest is not None
                and final_slot_res.diff_text
            ):
                print(final_slot_res.diff_text, file=sys.stderr)
            print(name)
        return 0


def _install_command(
    home: Path,
    args: argparse.Namespace,
    bind_gateways: Mapping[str, str],
    confirm_digest: str | None,
) -> int:
    binding_envs = list(getattr(args, "binding_envs", []))
    binding_id = getattr(args, "binding_id", None)
    if binding_envs or binding_id:
        return _install_with_binding(home, args, bind_gateways, confirm_digest, binding_envs, binding_id)

    pre_cfg = _load_config(home)
    if args.use:
        _scope(pre_cfg, None)
    req = {k: getattr(args, k) for k in ("range", "tag", "revision", "directory") if getattr(args, k)}
    pre_src, resolved_cat = _resolve_profile_source(home, pre_cfg, args.source, req)
    pre_overlay_map = dict(pre_cfg.environments.get("overlays", {}))
    pre_overlays = pre_overlay_map.get(args.alias, []) if args.alias else None
    pre_packages, pre_lock, pre_plan = _resolve_and_finalize_lock(
        home, pre_cfg, pre_src, pre_overlays, updating=False
    )
    pre_root = next(
        p for p in pre_packages if p.member["kind"] == "context" and p.member["name"] == pre_lock["root"]
    )
    pre_name = ident(args.alias or pre_lock["root"])
    pre_manifest_digest = _manifest_digest_for_pkg(pre_root)
    # Fail fast on name collision before prompting operator for gateway admission consent.
    try:
        pre_regs, _, _ = _locations(home)
        pre_old = _registration(pre_regs, pre_name)
    except (FileNotFoundError, ProfileError) as exc:
        if isinstance(exc, ProfileError) and exc.code != "profile_unknown":
            raise
        pre_old = None
    if pre_old is not None and pre_old["source"] != pre_src:
        raise ProfileError("profile_name_taken")

    slot, slot_mode, candidate_tpl = _effective_slot_requirement(pre_root.manifest, resolved_cat)
    slot_catalog_id = resolved_cat.catalog if resolved_cat is not None else "_direct"
    pre_slot_res = None
    if slot is not None:
        from . import catalog

        pre_slot_res = catalog.resolve_gateway_slot(
            pre_cfg,
            home,
            catalog_id=slot_catalog_id,
            profile_name=pre_name,
            slot=slot,
            gateway_mode=slot_mode,
            template=candidate_tpl,
            bind_gateways=bind_gateways,
            confirm_gateway_digest=confirm_digest,
            non_interactive=bool(getattr(args, "non_interactive", False)),
            dry_run=False,
            commit=False,
            lock_held=False,
        )

    with ManagerHomeLock(home) as lock:
        from .transactions import TransactionEngine
        TransactionEngine(home).require_recovered(lock)
        cfg = _load_config(home)
        if args.use:
            _scope(cfg, None)
        src, locked_resolved_cat = _resolve_profile_source(home, cfg, args.source, req)
        if src != pre_src:
            raise ProfileError("workspace_trust_binding_conflict")
        overlay_map = dict(cfg.environments.get("overlays", {}))
        overlays = overlay_map.get(args.alias, []) if args.alias else None
        consent = _PreLockConsent(
            profile_name=pre_name,
            manifest_digest=pre_manifest_digest,
            slot=slot,
            slot_mode=(slot_mode if slot is not None else None),
            catalog_id=(locked_resolved_cat.catalog if locked_resolved_cat is not None else slot_catalog_id),
            resolved_cat=locked_resolved_cat,
            pre_slot_res=pre_slot_res,
            bind_gateways=bind_gateways,
            confirm_digest=confirm_digest,
            final_slot_res=pre_slot_res,
        )
        name = _publish(
            home,
            cfg,
            src,
            args.alias,
            overlays,
            held=lock,
            extra={},
            imported=False,
            confirm=getattr(args, "confirm_system_delta", False),
            catalog_id=(locked_resolved_cat.catalog if locked_resolved_cat is not None else None),
            gateway_slot=slot,
            gateway_mode=(slot_mode if slot is not None else None),
            apply_recommended_launch_params=bool(
                getattr(args, "apply_recommended_launch_params", False)
            ),
            slot_consent=consent,
        )
        final_slot_res = consent.final_slot_res
        resolved_cat = locked_resolved_cat
        if args.use:
            _activate(home, name, _load_config(home), None, lock, takeover=args.takeover)
        if getattr(args, "json", False):
            loaded = load_profile(home, name)
            out_payload: dict[str, Any] = {"name": name, "pin": loaded["pin"], "action": "installed"}
            if resolved_cat is not None:
                out_payload["catalog"] = resolved_cat.catalog
            if "gateway" in loaded:
                out_payload["gateway"] = loaded["gateway"]
            if slot is not None:
                out_payload["gateway_slot"] = slot
                out_payload["gateway_mode"] = slot_mode
            if final_slot_res is not None:
                out_payload["gateway_resolution"] = final_slot_res.to_dict()
            if "recommended_launch_params" in loaded:
                out_payload["recommended_launch_params"] = loaded["recommended_launch_params"]
            print(json.dumps(out_payload, sort_keys=True))
        else:
            if (
                final_slot_res is not None
                and final_slot_res.source_kind in {"catalog_template", "operator_alias"}
                and confirm_digest is not None
                and final_slot_res.diff_text
            ):
                print(final_slot_res.diff_text, file=sys.stderr)
            print(name)
        return 0


def command(args: argparse.Namespace) -> int:
    op = args.profile_action
    if op == "generations" and args.generation_action == "inspect-draft":
        from .agent_generation_evidence import inspect
        return inspect(args)
    home = config.config_path().absolute().parent
    if op == "slots":
        from . import profile_slots
        raw_root = getattr(args, "name", None)
        root_name = ident(raw_root) if raw_root is not None else None
        slot_rows = profile_slots.list_slots(home, root_profile=root_name)
        if getattr(args, "json", False):
            print(json.dumps([row.to_dict() for row in slot_rows], sort_keys=True))
        elif not slot_rows:
            if root_name is not None:
                print(f"No profile slots found for {terminal_text(root_name)}.")
            else:
                print("No profile slots found.")
        else:
            for slot_row in slot_rows:
                kind = "ephemeral" if slot_row.ephemeral else "persistent"
                track = "yes" if slot_row.track_parent else "no"
                state = "leased" if slot_row.leased else "idle"
                if slot_row.leased_harnesses:
                    harnesses = ",".join(terminal_text(h) for h in slot_row.leased_harnesses)
                    state = f"{state} ({harnesses})"
                print(
                    f"{terminal_text(slot_row.ref)}  auth={terminal_text(slot_row.slot_auth_mode)}  "
                    f"kind={kind}  track_parent={track}  state={state}"
                )
        return 0
    if op == "fork":
        from . import profile_slots
        from .agent_env_adapters import resolve_harness_id
        root_name = ident(args.name)
        raw_harness = getattr(args, "harness", None)
        canonical_harness = resolve_harness_id(raw_harness) if raw_harness else None
        raw_tag = getattr(args, "slot_tag", None)
        ephemeral = bool(getattr(args, "ephemeral", False))
        track_parent = not bool(getattr(args, "no_track_parent", False))
        auth_mode = str(getattr(args, "auth_mode", "none") or "none")
        if raw_tag is not None:
            profile_slots.validate_slot_tag(raw_tag)
        elif not ephemeral:
            raise profile_slots.ProfileSlotError(
                "slot_tag_invalid",
                "--tag is required unless --ephemeral is set",
            )
        # Pre-lock syntax check before config is loaded; fork_slot re-validates with root_sb_enabled below.
        profile_slots.validate_slot_auth_mode(auth_mode, harness=canonical_harness, tier2_sandbox=False)
        with ManagerHomeLock(home) as lock:
            from .transactions import TransactionEngine
            TransactionEngine(home).require_recovered(lock)
            cfg = _load_config(home)
            try:
                regs, _, _ = _locations(home)
            except FileNotFoundError as exc:
                raise ProfileError("profile_unknown", root_name) from exc
            _registration(regs, root_name)
            perm_map = cfg.environments.get("permissions", {})
            matched_perm = agent_config._lookup_profile_ci(perm_map, root_name) if isinstance(perm_map, Mapping) else None
            root_perm = matched_perm[1] if matched_perm is not None else None
            perm_floor = agent_config.profile_permission_floor(root_name, cfg)
            sb_map = cfg.environments.get("sandbox", {})
            matched_sb = agent_config._lookup_profile_ci(sb_map, root_name) if isinstance(sb_map, Mapping) else None
            root_sb_enabled = bool(isinstance(matched_sb[1], Mapping) and matched_sb[1].get("enabled") is True) if matched_sb is not None else False
            sandboxed_bypass = (
                root_perm == "sandboxed_bypass"
                or perm_floor == "sandboxed_bypass"
                or (root_sb_enabled and root_perm == "yolo")
            )
            knobs = cfg.agent_policy()
            raw_iso = knobs.get("isolation", {})
            prof_iso_raw = agent_config.lookup_profile_map(raw_iso, root_name)
            prof_iso = prof_iso_raw if isinstance(prof_iso_raw, Mapping) else {}
            isolated_harnesses = frozenset(
                h for h, v in prof_iso.items() if isinstance(h, str) and v == "isolated"
            )
            info = profile_slots.fork_slot(
                home,
                root_name,
                slot_tag=raw_tag,
                auth_mode=auth_mode,
                ephemeral=ephemeral,
                track_parent=track_parent,
                harness=canonical_harness,
                allow_slot_cloning=bool(cfg.allow_slot_cloning),
                sandboxed_bypass=sandboxed_bypass,
                isolated_harnesses=isolated_harnesses,
                tier2_sandbox=root_sb_enabled,
            )
        if getattr(args, "json", False):
            print(json.dumps(info.to_dict(), sort_keys=True))
        else:
            print(
                f"forked {terminal_text(info.ref)} "
                f"auth_mode={terminal_text(info.slot_auth_mode)} "
                f"ephemeral={'yes' if info.ephemeral else 'no'} "
                f"track_parent={'yes' if info.track_parent else 'no'} "
                f"path={terminal_text(info.path)}"
            )
        return 0
    if op == "prune-slots":
        from . import profile_slots
        raw_root = getattr(args, "name", None)
        root_name = ident(raw_root) if raw_root is not None else None
        all_idle = bool(getattr(args, "all_idle", False))
        dry_run = bool(getattr(args, "dry_run", False))
        if dry_run:
            prune_result = profile_slots.prune_slots(
                home,
                root_profile=root_name,
                all_idle=all_idle,
                ephemeral_only=not all_idle,
                dry_run=True,
            )
        else:
            with ManagerHomeLock(home) as lock:
                from .transactions import TransactionEngine
                TransactionEngine(home).require_recovered(lock)
                prune_result = profile_slots.prune_slots(
                    home,
                    root_profile=root_name,
                    all_idle=all_idle,
                    ephemeral_only=not all_idle,
                    dry_run=False,
                    locked=lock,
                )
        if getattr(args, "json", False):
            print(json.dumps(prune_result, sort_keys=True))
        else:
            prefix = "prune-slots (dry-run): would prune" if prune_result["dry_run"] else "prune-slots: pruned"
            print(
                f"{prefix} {prune_result['pruned_count']} slot(s), "
                f"skipped {len(prune_result['skipped_leased'])} leased, "
                f"{len(prune_result['skipped_persistent'])} persistent"
            )
            for item in prune_result["pruned"]:
                print(f"  {terminal_text(item['ref'])}")
            for err in prune_result.get("errors", []):
                print(f"error: {terminal_text(err)}", file=sys.stderr)
        return 1 if prune_result.get("errors") else 0
    if op == "status":
        rows = _profile_status_rows(home, getattr(args, "name", None))
        if getattr(args, "json", False):
            payload: Any = rows[0] if getattr(args, "name", None) is not None else rows
            print(json.dumps(payload, sort_keys=True))
        else:
            print(_render_profile_status_text(rows))
        return 0
    if op == "rollback":
        gen_args = argparse.Namespace(
            name=args.name,
            pin=getattr(args, "pin", None),
            generation_action="activate" if getattr(args, "pin", None) else "rollback",
            json=getattr(args, "json", False),
            human_output=True,
        )
        return _generation(home, gen_args)
    if op == "compose" and args.action == "list":
        name = ident(args.name)
        try:
            regs, _, _ = _locations(home)
        except FileNotFoundError as exc:
            raise ProfileError("profile_unknown", name) from exc
        _registration(regs, name)
        rows = list(_load_config(home).environments.get("overlays", {}).get(name, []))
        print(json.dumps(rows))
        return 0
    if op in ("install", "import", "update"):
        from .agent_profiles_graph import require_profile_install_posture
        require_profile_install_posture(_load_config(home))
    if op == "install":
        bind_gateways = _parse_bind_gateway_args(getattr(args, "bind_gateway", []))
        confirm_digest = _validate_confirm_gateway_digest(getattr(args, "confirm_gateway_digest", None))
    else:
        bind_gateways = {}
        confirm_digest = None
    if op == "install" and getattr(args, "dry_run", False):
        return _dry_run_install(home, _load_config(home), args)
    if op == "update" and getattr(args, "dry_run", False):
        return _dry_run_update(home, _load_config(home), args)
    if op == "remove" and getattr(args, "dry_run", False):
        return _dry_run_remove(home, _load_config(home), args)
    if op in ("install", "import") and args.use or op == "use" and not args.clear:
        _scope(_load_config(home), getattr(args, "env", None))
    if op == "tools":
        from .agent_tool_catalog import stage_archive
        from .agent_profiles_commands import platform_id
        with ManagerHomeLock(home):
            staged = stage_archive(home,args.platform or platform_id(),args.archive.absolute())
        print(json.dumps({"archive":str(staged),"sha256":staged.name.split(".")[0]}))
        return 0
    if op != "prepare":
        from .agent_legacy_profile import ensure_default
        ensure_default(home)
    if op == "migrate-global":
        return 0
    if op == "prepare":
        from .agent_profiles_prepare import prepare
        return prepare(home, args)
    if op == "generations":
        return _generation(home, args)
    if op == "list":
        try:
            regs, _, _ = _locations(home)
        except FileNotFoundError:
            print("[]")
            return 0
        knobs = _load_config(home).environments
        scoped = knobs.get("scoped_current", {})
        print(json.dumps([{"name": n, "pin": load_profile(home, n)["pin"], "current": knobs.get("current_profile") == n,
                           "scopes": sorted(k for k, v in scoped.items() if v == n)} for n in _list(regs)]))
        return 0
    if op == "exec":
        import contextlib
        import subprocess
        from .agent_env import home_lease, resolve_environment
        argv = list(args.argv)
        env_id = None
        if argv[:1] == ["--env"]:
            if len(argv) < 4 or argv[2] != "--":
                raise ProfileError("profile_exec_arguments_invalid")
            env_id = ident(argv[1], "environment_unsupported")
            argv = argv[2:]
        argv = argv[1:] if argv[:1] == ["--"] else argv
        if not argv:
            raise ProfileError("profile_command_not_found")
        with contextlib.ExitStack() as held:
            inherited = dict(os.environ)
            fds: tuple[int, ...] = ()
            if env_id:
                with ManagerHomeLock(home) as held_lock:
                    resolve_environment(home, env_id, args.name, repair=True, locked=held_lock)
                    fds = (held.enter_context(home_lease(home, env_id, args.name, locked=held_lock)),)
                    inherited.update(resolve_environment(home, env_id, args.name, locked=held_lock)["env"])
            with ManagerHomeLock(home):
                from .agent_profiles_purge import command_lease
                fds += (held.enter_context(command_lease(home,args.name)),)
                data = load_profile(home, args.name, env_id or "claude_code")
                decision = data.get("command_fragment")
                if not decision:
                    raise ProfileError("profile_command_not_found")
                fragment = {"fragment":"launch-env-fragment-v9", "profile":{"name":data["name"], "lock_sha256":data["pin"][7:]}, **decision}
                root = verify_command_root(home, fragment)
                target = root / ident(argv[0], "profile_command_not_found")
                if not target.is_file() or not os.access(target, os.X_OK):
                    raise ProfileError("profile_command_not_found")
                from .agent_command_path import assemble
                _,inherited["PATH"] = assemble(home,root,inherited.get("PATH",""),managed=False)
                child = subprocess.Popen([str(target), *argv[1:]], env=inherited, pass_fds=fds)
            result = child.wait()
        return 128 - result if result < 0 else result
    if op == "install":
        return _install_command(home, args, bind_gateways, confirm_digest)

    with ManagerHomeLock(home) as lock:
        from .transactions import TransactionEngine
        TransactionEngine(home).require_recovered(lock)
        cfg = _load_config(home)
        if op == "remove" and args.purge:
            from .agent_profiles_purge import command_lease, finish, ticket
            pending = ticket(home, args.name)
            if pending:
                with command_lease(home,args.name,exclusive=True):
                    finish(home,args.name,pending)
                return 0
        knobs = cfg.environments
        overlay_map = dict(knobs.get("overlays", {}))
        if op == "use":
            if args.clear:
                if args.name:
                    raise ProfileError("profile_use_invalid")
                if args.env:
                    default = knobs.get("current_profile")
                    if default is None:
                        raise ProfileError("profile_unknown", "no machine current profile")
                    _activate(home, default, cfg, args.env, lock, takeover=args.takeover)
                else:
                    agent_config.set_knob("current_profile", None, locked=True)
            else:
                _activate(home, ident(args.name), cfg, args.env, lock, takeover=args.takeover)
            return 0
        if op == "import":
            if args.use:
                _scope(cfg, None)
            args.alias = ident(args.alias or "imported")
            src = _import(home, cfg, args.alias, args.allow_lossy)
            overlays = overlay_map.get(args.alias, []) if args.alias else None
            from .agent_env_bind import binding
            with binding(home, getattr(args, "source", ""), args.alias, getattr(args, "binding_envs", []),
                         getattr(args, "binding_id", None)) as grants:
                name = _publish(
                    home,
                    cfg,
                    src,
                    args.alias,
                    overlays,
                    held=lock,
                    extra=grants,
                    imported=True,
                    confirm=getattr(args, "confirm_system_delta", False),
                )
            if args.use:
                _activate(home, name, _load_config(home), None, lock, takeover=args.takeover)
            if getattr(args, "json", False):
                print(json.dumps({"name": name, "pin": load_profile(home, name)["pin"], "action": "installed"}, sort_keys=True))
            else:
                print(name)
            return 0
        try:
            regs, _, _ = _locations(home)
        except FileNotFoundError as exc:
            if op == "update" and args.all:
                if getattr(args, "json", False):
                    print(json.dumps({"action": "updated", "profiles": []}, sort_keys=True))
                return 0
            target_name = getattr(args, "name", None) or knobs.get("current_profile")
            raise ProfileError("profile_unknown", ident(target_name) if target_name else "") from exc
        if op == "update":
            if args.name and args.all:
                raise ProfileError("profile_update_invalid")
            updated_rows: list[dict[str, Any]] = []
            for name in _list(regs) if args.all else [ident(args.name or knobs.get("current_profile"))]:
                r = _registration(regs, name)
                _publish(home, cfg, r["source"], name, overlay_map.get(name, []), held=lock, confirm=args.confirm_system_delta, updating=True)
                updated_rows.append({"name": name, "pin": load_profile(home, name)["pin"]})
            if getattr(args, "json", False):
                print(json.dumps({"action": "updated", "profiles": updated_rows}, sort_keys=True))
            return 0
        name = ident(args.name)
        orphan = False
        try:
            r = _registration(regs, name)
        except ProfileError as exc:
            if exc.code != "profile_unknown" or op != "remove" or not args.purge:
                raise
            archive = checked_dir(checked_dir(regs.parent / "history") / name)
            pins = sorted(entry.name for entry in archive.iterdir())
            if not pins or any(not HEX.fullmatch(pin) for pin in pins):
                raise
            r = _registration(regs, name, path=archive/pins[-1])
            orphan = True
        if op == "compose":
            rows = list(overlay_map.get(name, []))
            if args.action == "list":
                print(json.dumps(rows))
                return 0
            if "environments.overlays" in agent_config.system_locks() or not knobs.get("overlays_allowed", True):
                raise ProfileError("environment_knob_locked")
            source, row = _resolve_overlay_row(home, cfg, args, is_add=(args.action == "add"))
            if args.action == "add":
                if row not in rows:
                    rows.append(row)
            elif not any(existing_row["source"] == source for existing_row in rows):
                raise ProfileError("environment_composition_invalid")
            else:
                rows = [existing_row for existing_row in rows if existing_row["source"] != source]
            knob = agent_config.plan_knob("overlays", {**overlay_map, name: rows})
            _publish(home, cfg, r["source"], name, rows, held=lock, extra=knob)
            return 0
        if op == "remove":
            from .agent_env import ensure_profile_idle
            if name == knobs.get("current_profile") or name in knobs.get("scoped_current", {}).values():
                raise ProfileError("profile_in_use")
            ensure_profile_idle(home, name, locked=lock)
            root_name = (record(regs.parent/"locks"/r["lock"])["root"] if orphan else load_profile(home, name)["lock"]["root"])
            for other in _list(regs):
                if other != name and any(row["overlay"] and row["name"] == root_name for row in load_profile(home, other)["members"]):
                    raise ProfileError("profile_in_use")
            from .agent_env import publish_activation
            from .agent_env_bind import retire
            from . import catalog
            changes: dict[Path, Any] = dict(retire(home, profile=name))
            changes.update(catalog.plan_catalog_bindings_removal_for_profile(home, name))
            if name in overlay_map:
                del overlay_map[name]
                changes.update(agent_config.plan_knob("overlays", overlay_map))
            matched_gw_bind = agent_config._lookup_profile_ci(cfg.network.gateway_bindings, name)
            if matched_gw_bind is not None:
                changes.update(
                    _plan_config_network_edits(
                        home,
                        profile_gateway_binding=(matched_gw_bind[0], None),
                        existing_changes=changes,
                    )
                )
            if not orphan:
                changes[regs / (name + ".json")] = None
            if args.purge:
                from .agent_profiles_purge import command_lease, finish, plan
                with command_lease(home, name, exclusive=True):
                    claim, payload = plan(home, name)
                    changes[claim] = payload
                    publish_activation(home, [], lock, changes)
                    finish(home, name, claim)
            else:
                publish_activation(home, [], lock, changes)
            if getattr(args, "json", False):
                print(json.dumps({"name": name, "purged": bool(args.purge), "action": "removed"}, sort_keys=True))
            return 0
    raise ProfileError("profile_operation_unknown")


def register_profile(subparsers: Any) -> None:
    from . import profile_slots
    from .agent_env_adapters import HARNESS_ALIASES

    profile = subparsers.add_parser(
        "profile",
        help="Install, update, inspect, and roll back agent profiles",
        epilog=(
            "Primary commands: install, update, rollback, list, status, remove, exec, compose, fork, slots, prune-slots.\n"
            "Legacy/advanced commands remain available: use, generations, prepare, import, migrate-global, tools."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = profile.add_subparsers(
        dest="profile_action",
        required=True,
        metavar="{install,update,rollback,list,status,remove,exec,compose,fork,slots,prune-slots}",
    )
    profile.set_defaults(agent_handler=command)
    def source_flags(parser: argparse.ArgumentParser) -> None:
        group = parser.add_mutually_exclusive_group()
        for flag in ("range", "tag", "revision"):
            group.add_argument("--" + flag)
        parser.add_argument("--directory")
    p = commands.add_parser("install", help="Install a profile from a Git URL, catalog reference, or local path")
    p.add_argument("source")
    p.add_argument("--env", dest="binding_envs", action="append", default=[], help="Bind the exact local repository to this environment (repeatable)")
    p.add_argument("--binding-id", help="Idempotent local binding request identity")
    p.add_argument("--as", dest="alias")
    p.add_argument("--use", action="store_true")
    p.add_argument("--takeover", action="store_true")
    p.add_argument("--confirm-system-delta", action="store_true")
    p.add_argument(
        "--bind-gateway",
        dest="bind_gateway",
        action="append",
        default=[],
        metavar="SLOT=GATEWAY",
        help="Bind a profile gateway_slot to an existing local gateway (repeatable)",
    )
    p.add_argument(
        "--confirm-gateway-digest",
        dest="confirm_gateway_digest",
        default=None,
        metavar="DIGEST",
        help="Confirm gateway template admission matching this sha256:<hex64> digest",
    )
    p.add_argument(
        "--apply-recommended-launch-params",
        dest="apply_recommended_launch_params",
        action="store_true",
        help="Opt in to writing validated non-privilege recommended_launch_params to launch-defaults.json",
    )
    p.add_argument("--dry-run", action="store_true", help="Validate and plan installation without writing")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    source_flags(p)
    p = commands.add_parser("update", help="Update one or all installed profiles")
    p.add_argument("name", nargs="?")
    p.add_argument("--all", action="store_true")
    p.add_argument("--confirm-system-delta", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Check for updates without writing")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    p = commands.add_parser("rollback", help="Roll back a profile to its previous or pinned generation")
    p.add_argument("name")
    p.add_argument("pin", nargs="?", help="Optional retained generation digest (defaults to previous generation)")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    commands.add_parser("list", help="List installed profiles").add_argument("--json", action="store_true")
    p = commands.add_parser("status", help="Show read-only status of installed profiles and generations")
    p.add_argument("name", nargs="?", help="Optional profile name")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    p = commands.add_parser("remove", help="Remove an installed profile")
    p.add_argument("name")
    p.add_argument("--purge", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Validate removal without writing")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    p = commands.add_parser("exec", help="Execute a command exported by an installed profile")
    p.add_argument("name")
    p.add_argument("argv", nargs=argparse.REMAINDER)
    p = commands.add_parser(
        "compose",
        help="Manage profile overlays (compose <name> add|remove|list or compose add|remove|list <name>)",
    )
    edits = p.add_subparsers(dest="action", required=True)
    for key in ("add", "remove", "list"):
        edit = edits.add_parser(key)
        edit.add_argument("name")
        if key != "list":
            edit.add_argument("source")
        if key == "add":
            edit.add_argument("--weight", type=int)
            source_flags(edit)
    p = commands.add_parser(
        "fork",
        help="Fork a SafeName profile slot for concurrent isolated launches",
    )
    p.add_argument("name", metavar="ROOT_PROFILE", help="Installed root profile name")
    p.add_argument(
        "--tag",
        dest="slot_tag",
        default=None,
        metavar="SLOT_TAG",
        help="SafeName slot tag (auto-generated when --ephemeral is set)",
    )
    p.add_argument(
        "--auth-mode",
        dest="auth_mode",
        choices=profile_slots.VALID_SLOT_AUTH_MODES,
        default="none",
        help="Slot credential mode (brokered_placeholder, none, copy_api_token, symlink_subscription)",
    )
    p.add_argument(
        "--ephemeral",
        action="store_true",
        help="Mark slot as ephemeral (pruned automatically by csk gc when idle)",
    )
    p.add_argument(
        "--no-track-parent",
        dest="no_track_parent",
        action="store_true",
        help="Do not track parent profile updates",
    )
    p.add_argument(
        "--harness",
        choices=sorted(HARNESS_ALIASES),
        default=None,
        help="Optional harness target for slot auth mode validation",
    )
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")

    p = commands.add_parser("slots", help="List forked profile slots and live lease state")
    p.add_argument("name", nargs="?", metavar="ROOT_PROFILE", help="Optional root profile filter")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")

    p = commands.add_parser(
        "prune-slots",
        help="Prune idle profile slots while preserving live leased slots",
    )
    p.add_argument("name", nargs="?", metavar="ROOT_PROFILE", help="Optional root profile filter")
    prune_scope = p.add_mutually_exclusive_group()
    prune_scope.add_argument(
        "--all-idle",
        dest="all_idle",
        action="store_true",
        help="Prune both persistent and ephemeral idle slots",
    )
    prune_scope.add_argument(
        "--ephemeral-only",
        dest="ephemeral_only",
        action="store_true",
        help="Prune only idle ephemeral slots (default)",
    )
    p.add_argument("--dry-run", action="store_true", help="Report slots that would be pruned without deleting")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")

    # Legacy and advanced subcommands kept functional outside primary help listing.
    p = commands.add_parser("use")
    p.add_argument("name", nargs="?")
    scope = p.add_mutually_exclusive_group()
    scope.add_argument("--env")
    scope.add_argument("--target", dest="env", choices=["xcode-coding-assistant"])
    p.add_argument("--clear", action="store_true")
    p.add_argument("--takeover", action="store_true")
    subgroup = commands.add_parser("generations").add_subparsers(dest="generation_action", required=True)
    draft = subgroup.add_parser("inspect-draft", help="Verify published generation evidence and the abstract A1 replay trace")
    draft.add_argument("--archive", type=Path)
    draft.add_argument("--pair")
    for action in ("list", "inspect", "activate", "rollback"):
        gen = subgroup.add_parser(action)
        gen.add_argument("name")
        if action in ("inspect", "activate"):
            gen.add_argument("pin")
    p = commands.add_parser("prepare")
    p.add_argument("source_or_name")
    p.add_argument("--non-interactive", action="store_true")
    p = commands.add_parser("import")
    p.add_argument("--as", dest="alias")
    p.add_argument("--allow-lossy", action="store_true")
    p.add_argument("--use", action="store_true")
    p.add_argument("--takeover", action="store_true")
    commands.add_parser("migrate-global")
    tools_group = commands.add_parser("tools").add_subparsers(dest="tool_action", required=True)
    stage = tools_group.add_parser("stage")
    stage.add_argument("--archive", type=Path, required=True)
    stage.add_argument("--platform", choices=["darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64"])
