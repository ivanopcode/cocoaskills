"""Profile lifecycle and checked projection of immutable package trees."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import agent_config, config, protocol_json
from .agent_profiles_graph import declaration, graph, read_manifest
from .agent_profiles_store import (
    Package, ProfileError, checked_dir, digest, fields, ident, protected,
    record, render, save, scan, write_tree,
)
from .locking import ManagerHomeLock
from .terminal import terminal_text

HEX = re.compile(r"[a-f0-9]{64}")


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
    fields(raw, {"name", "source", "overlays", "lock", "entries", "imported"}, {"command_fragment", "previous"}, "environment_store_untrusted")
    if raw["name"] != name or not isinstance(raw["lock"], str) or not HEX.fullmatch(raw["lock"]) or not isinstance(raw["entries"], list):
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
    return dict(name=name, pin=pin, lock=lock, command_fragment=command_fragment, skill_executables=skill_modes,
                root_modules=roots, muse_seeds=muse_seeds, root_context=root_context, system_prompt=system_prompt,
                marker_profile=marker, precedence=precedence, members=members, mcp=mcp,
                skills={p.member["name"]: store / digest(p.files) for p in packages if p.member["kind"] == "skill" and p.member["name"] in active_skills
                    and not (root.source.get("local") == "default" and
                             root.source["skills"].get(p.member["name"], {}).get("mode") == "runtime")}, **settings)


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
    from .agent_profiles_skills import derive, hash_value
    plan, _ = derive(home, packages)
    if plan:
        for m in lock["members"]:
            if m["kind"] == "skill":
                m.setdefault("directory", ".")
        lock.update(schema_version=5, skill_plan=plan, skill_plan_sha256=hash_value(plan))
    validate_profile_lock(lock)
    return packages, lock, plan


def _publish(home: Path, cfg: config.GlobalConfig, source: dict[str, Any], alias: str | None,
             overlays: list[dict[str, Any]] | None, *, held: ManagerHomeLock, extra: dict[Path, bytes] | None = None, imported: bool = False, confirm: bool = False, updating: bool = False) -> str:
    packages, lock, plan = _resolve_and_finalize_lock(home, cfg, source, overlays, updating=updating)
    name = ident(alias or lock["root"])
    from .agent_env_bind import BindingEdits
    if isinstance(extra, BindingEdits) and extra.profile != name:
        raise ProfileError("workspace_trust_binding_conflict")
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
        ensure_profile_idle(home, name)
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
    value = {"name": name, "source": source, "overlays": overlays, "imported": imported or bool(old and old["imported"]), "lock": sha, "entries": entries}
    if commands:
        value["command_fragment"] = commands
    if old and old["lock"] != sha:
        value["previous"] = old["lock"]
    elif old and old.get("previous"):
        value["previous"] = old["previous"]
    if retained:
        if {k: v for k,v in value.items() if k != "previous"} != {k: v for k,v in retained.items() if k != "previous"}:
            raise ProfileError("profile_generation_conflict")
    else:
        save(history / sha, value)
    from .agent_env import publish_activation
    changes: dict[Path, Any] = dict(extra or {})
    if value != old:
        changes[regs / (name + ".json")] = protocol_json.canonical_bytes(value)
    if isinstance(extra, BindingEdits):
        extra.recheck()
    publish_activation(home, [], held, changes, binding_grant=isinstance(extra, BindingEdits) and bool(extra))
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
            tree.mkdir()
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
        rows.append(
            {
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
        )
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
        lines.append(f"  generations: {len(row['retained_generations'])}")
        lines.append(f"  members: {len(row['members'])}")
    return "\n".join(lines)


def _dry_run_install(home: Path, cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if args.use:
        _scope(cfg, None)
    req = {k: getattr(args, k) for k in ("range", "tag", "revision", "directory") if getattr(args, k)}
    src = declaration(args.source, req)
    overlay_map = dict(cfg.environments.get("overlays", {}))
    overlays = overlay_map.get(args.alias, []) if args.alias else None
    packages, lock, _ = _resolve_and_finalize_lock(home, cfg, src, overlays, updating=False)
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
    payload = {
        "dry_run": True,
        "action": "install",
        "name": name,
        "pin": pin,
        "existing_pin": ("sha256:" + existing["lock"]) if existing else None,
        "changed": existing is None or existing["lock"] != pin[7:],
        "members": len(packages),
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"dry-run: install profile {terminal_text(name)} ({pin[:19]})")
    return 0


def _dry_run_update(home: Path, cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if args.name and args.all:
        raise ProfileError("profile_update_invalid")
    knobs = cfg.environments
    overlay_map = dict(knobs.get("overlays", {}))
    try:
        regs, _, _ = _locations(home)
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
        _, lock, _ = _resolve_and_finalize_lock(home, cfg, r["source"], overlay_map.get(name, []), updating=True)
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
        ensure_profile_idle(home, name)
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


def command(args: argparse.Namespace) -> int:
    op = args.profile_action
    if op == "generations" and args.generation_action == "inspect-draft":
        from .agent_generation_evidence import inspect
        return inspect(args)
    home = config.config_path().absolute().parent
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
                resolve_environment(home, env_id, args.name, repair=True)
                fds = (held.enter_context(home_lease(home, env_id, args.name)),)
                inherited.update(resolve_environment(home, env_id, args.name)["env"])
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
        if op in ("install", "import"):
            if args.use:
                _scope(cfg, None)
            if op == "install":
                req = {k: getattr(args, k) for k in ("range", "tag", "revision", "directory") if getattr(args, k)}
                src = declaration(args.source, req)
            else:
                args.alias = ident(args.alias or "imported")
                src = _import(home, cfg, args.alias, args.allow_lossy)
            overlays = overlay_map.get(args.alias, []) if args.alias else None
            from .agent_env_bind import binding
            with binding(home, getattr(args, "source", ""), args.alias, getattr(args, "binding_envs", []),
                         getattr(args, "binding_id", None)) as grants:
                name = _publish(home, cfg, src, args.alias, overlays, held=lock, extra=grants,
                                imported=op == "import", confirm=getattr(args, "confirm_system_delta", False))
            if args.use:
                _activate(home, name, cfg, None, lock, takeover=args.takeover)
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
            source = args.source
            if Path(source).is_absolute() or source.startswith(("./", "../")):
                source = str(Path(source).absolute())
            if args.action == "add":
                row = {"source": source, **{k: getattr(args, k) for k in ("weight", "revision", "tag", "range", "directory") if getattr(args, k) is not None}}
                if row not in rows:
                    rows.append(row)
            elif not any(row["source"] == source for row in rows):
                raise ProfileError("environment_composition_invalid")
            else:
                rows = [row for row in rows if row["source"] != source]
            knob = agent_config.plan_knob("overlays", {**overlay_map, name: rows})
            _publish(home, cfg, r["source"], name, rows, held=lock, extra=knob)
            return 0
        if op == "remove":
            from .agent_env import ensure_profile_idle
            if name == knobs.get("current_profile") or name in knobs.get("scoped_current", {}).values():
                raise ProfileError("profile_in_use")
            ensure_profile_idle(home, name)
            root_name = (record(regs.parent/"locks"/r["lock"])["root"] if orphan else load_profile(home, name)["lock"]["root"])
            for other in _list(regs):
                if other != name and any(row["overlay"] and row["name"] == root_name for row in load_profile(home, other)["members"]):
                    raise ProfileError("profile_in_use")
            from .agent_env import publish_activation
            from .agent_env_bind import retire
            changes: dict[Path, Any] = dict(retire(home, profile=name))
            if name in overlay_map:
                del overlay_map[name]
                changes.update(agent_config.plan_knob("overlays", overlay_map))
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
    profile = subparsers.add_parser(
        "profile",
        help="Install, update, inspect, and roll back agent profiles",
        epilog=(
            "Primary commands: install, update, rollback, list, status, remove, exec, compose.\n"
            "Legacy/advanced commands remain available: use, generations, prepare, import, migrate-global, tools."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = profile.add_subparsers(
        dest="profile_action",
        required=True,
        metavar="{install,update,rollback,list,status,remove,exec,compose}",
    )
    profile.set_defaults(agent_handler=command)
    def source_flags(parser: argparse.ArgumentParser) -> None:
        group = parser.add_mutually_exclusive_group()
        for flag in ("range", "tag", "revision"):
            group.add_argument("--" + flag)
        parser.add_argument("--directory")
    p = commands.add_parser("install", help="Install a profile from a Git URL or local path")
    p.add_argument("source")
    p.add_argument("--env", dest="binding_envs", action="append", default=[], help="Bind the exact local repository to this environment (repeatable)")
    p.add_argument("--binding-id", help="Idempotent local binding request identity")
    p.add_argument("--as", dest="alias")
    p.add_argument("--use", action="store_true")
    p.add_argument("--takeover", action="store_true")
    p.add_argument("--confirm-system-delta", action="store_true")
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
