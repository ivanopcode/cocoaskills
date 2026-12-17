"""Read-only machine health summary for ``csk doctor``."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import sys
from typing import Any

from . import build_ssh, config, dispatch, manifest, status, transactions
from .agent_env_adapters import ADAPTERS, HARNESS_SHORT_NAMES
from .exit_codes import EXIT_DRIFT, EXIT_OK, EXIT_POLICY, classify_exception
from .terminal import terminal_text


def _same_dir(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        try:
            return left.resolve() == right.resolve()
        except OSError:
            return left == right


def _is_real_dir(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode)


def _collect_custody_tier_check(cfg: config.GlobalConfig | None) -> tuple[dict[str, Any], bool]:
    """Report actual credential custody tier and validate ``security.min_custody_tier``."""
    from . import gateway_keychain

    actual_tier = gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID
    if cfg is None:
        return (
            {
                "name": "custody_tier",
                "status": "error",
                "custody_tier": actual_tier,
                "min_custody_tier": None,
                "satisfied": False,
                "reason_code": "config_unavailable",
                "detail": "configuration failed to load; security.min_custody_tier cannot be verified",
            },
            True,
        )
    min_tier = cfg.security_min_custody_tier
    try:
        gateway_keychain.check_custody_tier(actual_tier, min_tier)
    except gateway_keychain.GatewayKeychainError as exc:
        return (
            {
                "name": "custody_tier",
                "status": "error",
                "custody_tier": actual_tier,
                "min_custody_tier": min_tier,
                "satisfied": False,
                "reason_code": exc.code,
                "detail": str(exc),
            },
            True,
        )
    return (
        {
            "name": "custody_tier",
            "status": "ok",
            "custody_tier": actual_tier,
            "min_custody_tier": min_tier,
            "satisfied": True,
        },
        False,
    )


def _read_small_proc_sysctl(path: Path) -> str | None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(64).strip()
    except OSError:
        return None


def _probe_sandbox_runtime_static(*, platform_override: str | None = None) -> Any:
    """Strictly zero-spawn static check of Tier 2 OS sandbox availability."""
    from . import sandbox_runtime

    platform_name = (platform_override or sys.platform).lower()
    if platform_name == "win32" or platform_name.startswith("win") or platform_name == "cygwin":
        return sandbox_runtime.SandboxProbeResult(
            available=False,
            driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
            tier=sandbox_runtime.SANDBOX_TIER_NONE,
            reason_code="sandbox_platform_unsupported",
            detail="Tier 2 OS sandbox is not supported on Windows",
        )
    if platform_name == "darwin":
        exec_bin = sandbox_runtime._locate_macos_sandbox_exec()
        if not exec_bin:
            return sandbox_runtime.SandboxProbeResult(
                available=False,
                driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
                tier=sandbox_runtime.SANDBOX_TIER_NONE,
                reason_code="sandbox_exec_unavailable",
                detail="macOS sandbox-exec binary not found in trusted system paths",
            )
        return sandbox_runtime.SandboxProbeResult(
            available=True,
            driver=sandbox_runtime.SANDBOX_DRIVER_SEATBELT,
            tier=sandbox_runtime.SANDBOX_TIER_TIER2,
            reason_code=None,
            detail=(
                f"sandbox-exec binary present at {exec_bin} "
                "(static check; run csk doctor --all or --probe-sandbox for live kernel probe)"
            ),
        )
    if platform_name.startswith("linux"):
        bwrap_bin = sandbox_runtime._locate_bwrap()
        if not bwrap_bin:
            return sandbox_runtime.SandboxProbeResult(
                available=False,
                driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
                tier=sandbox_runtime.SANDBOX_TIER_NONE,
                reason_code="bwrap_unavailable",
                detail="bubblewrap (bwrap) binary not found in trusted system paths",
            )
        userns_clone = _read_small_proc_sysctl(Path("/proc/sys/kernel/unprivileged_userns_clone"))
        if userns_clone == "0":
            return sandbox_runtime.SandboxProbeResult(
                available=False,
                driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
                tier=sandbox_runtime.SANDBOX_TIER_NONE,
                reason_code="bwrap_unavailable",
                detail="unprivileged user namespaces disabled (/proc/sys/kernel/unprivileged_userns_clone=0)",
            )
        max_userns = _read_small_proc_sysctl(Path("/proc/sys/user/max_user_namespaces"))
        if max_userns == "0":
            return sandbox_runtime.SandboxProbeResult(
                available=False,
                driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
                tier=sandbox_runtime.SANDBOX_TIER_NONE,
                reason_code="bwrap_unavailable",
                detail="user namespaces disabled (/proc/sys/user/max_user_namespaces=0)",
            )
        apparmor_restrict = _read_small_proc_sysctl(
            Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        )
        aa_note = (
            "apparmor_restrict_unprivileged_userns=1 active; "
            if apparmor_restrict == "1"
            else ""
        )
        return sandbox_runtime.SandboxProbeResult(
            available=True,
            driver=sandbox_runtime.SANDBOX_DRIVER_BWRAP,
            tier=sandbox_runtime.SANDBOX_TIER_TIER2,
            reason_code=None,
            detail=(
                f"bubblewrap binary present at {bwrap_bin} "
                f"(static check; {aa_note}run csk doctor --all or --probe-sandbox for live kernel probe)"
            ),
        )
    return sandbox_runtime.SandboxProbeResult(
        available=False,
        driver=sandbox_runtime.SANDBOX_DRIVER_NONE,
        tier=sandbox_runtime.SANDBOX_TIER_NONE,
        reason_code="sandbox_platform_unsupported",
        detail=f"Tier 2 OS sandbox is not supported on platform {platform_name!r}",
    )


def _config_mandates_tier2_sandbox(cfg: config.GlobalConfig | None) -> bool:
    if cfg is None:
        return False
    if any(sb.enabled for sb in cfg.environments_sandbox.values()):
        return True
    if any(proj.sandbox is not None and proj.sandbox.enabled for proj in cfg.projects.values()):
        return True
    env_perms = cfg.environments.get("permissions")
    if isinstance(env_perms, dict) and any(
        v == "sandboxed_bypass" or (cfg.sandbox_required_for_bypass and v == "yolo")
        for v in env_perms.values()
    ):
        return True
    return False


def _collect_sandbox_runtime_check(
    cfg: config.GlobalConfig | None = None,
    *,
    live: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Run static zero-spawn or live kernel Tier 2 OS sandbox availability check."""
    from . import sandbox_runtime

    if live:
        probe = sandbox_runtime.probe_sandbox_runtime()
        probe_mode = "live"
    else:
        probe = _probe_sandbox_runtime_static()
        probe_mode = "static"
    required_by_policy = _config_mandates_tier2_sandbox(cfg)
    has_error = (not probe.available) and required_by_policy
    row_status = "ok" if probe.available else ("error" if has_error else "warn")
    row: dict[str, Any] = {
        "name": "sandbox_runtime",
        "status": row_status,
        "probe_mode": probe_mode,
        "required_by_policy": required_by_policy,
        **probe.to_dict(),
    }
    if sys.platform.startswith("linux"):
        aa_val = _read_small_proc_sysctl(Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"))
        if aa_val is not None:
            row["apparmor_restrict_unprivileged_userns"] = aa_val == "1"
    return row, has_error


def _check_private_dir_custody(path: Path, label: str) -> str | None:
    """Verify an existing directory is not a symlink and has safe private ownership/permissions."""
    if not os.path.lexists(path):
        return None
    try:
        st = path.lstat()
    except OSError as exc:
        return f"{label}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"{label}: directory must not be a symlink ({path})"
    if not stat.S_ISDIR(st.st_mode):
        return f"{label}: expected directory ({path})"
    if sys.platform != "win32":
        if st.st_uid != os.geteuid():
            return f"{label}: directory not owned by current user ({path})"
        if (st.st_mode & 0o077) != 0:
            return f"{label}: directory permissions must be 0700 ({path})"
    return None


def _collect_gateway_pools_check(
    cfg: config.GlobalConfig | None,
    csk_home: Path,
) -> tuple[dict[str, Any], bool]:
    """Inspect configured and running ``shared_pool`` sidecars strictly read-only."""
    from . import gateway_chain, gateway_config, gateway_keychain, gateway_pool, identifiers

    configured_ids: set[str] = set()
    configured_meta: dict[str, dict[str, Any]] = {}
    valid_profiles: dict[str, gateway_config.GatewayProfile] = {}
    pool_errors: list[str] = []
    pool_warnings: list[str] = []

    if cfg is not None:
        sys_gws = (
            gateway_config._read_system_policy_gateways()
            if cfg.security_posture == "hardened"
            else None
        )
        for gw_id, raw_gw in sorted(cfg.network.gateways.items()):
            gw_from_sys = (
                bool(isinstance(sys_gws, dict) and sys_gws.get(gw_id) == raw_gw)
                if sys_gws is not None
                else None
            )
            try:
                prof = gateway_config.parse_gateway_profile(
                    gw_id,
                    raw_gw,
                    posture=cfg.security_posture,
                    from_system_policy=gw_from_sys,
                )
            except gateway_config.GatewayConfigError:
                continue
            valid_profiles[prof.id] = prof
            if prof.lifecycle == "shared_pool" and prof.driver != "policy-proxy":
                configured_ids.add(prof.id)
                configured_meta[prof.id] = {
                    "kind": "gateway",
                    "hops": [prof.id],
                    "chain_digest_sha256": gateway_chain.compute_chain_digest_sha256([prof]),
                    "custody_tier": prof.custody_tier,
                }

        if cfg.network.chains:
            aliases: dict[str, str] = {
                str(alias): str(target)
                for alias, target in cfg.network.gateway_aliases.items()
                if isinstance(alias, str) and isinstance(target, str) and target in valid_profiles
            }
            for prof in valid_profiles.values():
                for prof_alias in prof.aliases:
                    aliases.setdefault(prof_alias, prof.id)
            try:
                chains = gateway_config.load_gateway_chains_from_config(
                    cfg,
                    profiles=valid_profiles,
                    aliases=aliases,
                    require_hop_targets=True,
                )
            except gateway_config.GatewayConfigError as exc:
                pool_errors.append(f"chains: {exc}")
                chains = {}
            for chain_id, chain_cfg in sorted(chains.items()):
                try:
                    hops = gateway_chain.validate_gateway_chain(
                        chain_cfg,
                        valid_profiles,
                        aliases,
                        min_custody_tier=cfg.security_min_custody_tier,
                    )
                except (gateway_config.GatewayConfigError, gateway_chain.GatewayChainError) as exc:
                    pool_errors.append(f"chain {chain_id}: {exc}")
                    continue
                if gateway_pool.is_shared_pool_hops(hops):
                    configured_ids.add(chain_id)
                    configured_meta[chain_id] = {
                        "kind": "chain",
                        "hops": [hop.id for hop in hops],
                        "chain_digest_sha256": gateway_chain.compute_chain_digest_sha256(hops),
                        "custody_tier": gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID,
                    }

    discovered_ids: set[str] = set()
    if os.path.lexists(csk_home):
        if not _is_real_dir(csk_home):
            pool_errors.append(f"csk_home: must be a real directory ({csk_home})")
        else:
            for rel_parts, suffix in (
                (("state", "gateway-pools"), ".json"),
                (("run", "gateway-pools"), ".sock"),
            ):
                parent = csk_home / rel_parts[0]
                target_dir = parent / rel_parts[1]
                if os.path.lexists(parent) and not _is_real_dir(parent):
                    pool_errors.append(f"{rel_parts[0]}: must be a real directory ({parent})")
                    continue
                custody_err = _check_private_dir_custody(target_dir, "/".join(rel_parts))
                if custody_err is not None:
                    pool_errors.append(custody_err)
                    continue
                if not _is_real_dir(target_dir):
                    continue
                try:
                    entries = sorted(target_dir.iterdir(), key=lambda p: p.name)
                except OSError as exc:
                    pool_errors.append(f"{'/'.join(rel_parts)}: {exc}")
                    continue
                for entry in entries:
                    if entry.is_symlink():
                        pool_errors.append(
                            f"{'/'.join(rel_parts)}/{entry.name}: pool state entry must not be a symlink"
                        )
                        continue
                    if entry.name.endswith(suffix):
                        candidate = entry.name[: -len(suffix)]
                        if identifiers.is_valid_identifier(candidate):
                            discovered_ids.add(candidate)

    pool_rows: list[dict[str, Any]] = []

    for pool_id in sorted(configured_ids | discovered_ids):
        meta = configured_meta.get(pool_id, {})
        try:
            raw_status = gateway_pool.pool_status(csk_home, pool_id, cfg=cfg)
        except (gateway_pool.GatewayPoolError, gateway_config.GatewayConfigError, OSError, ValueError) as exc:
            pool_errors.append(f"{pool_id}: {exc}")
            pool_rows.append({
                "pool_id": pool_id,
                "configured": pool_id in configured_ids,
                "running": False,
                "stale": False,
                "revoked": False,
                "pid": None,
                "active_holder_count": 0,
                "chain_digest_sha256": meta.get("chain_digest_sha256"),
                "custody_tier": meta.get("custody_tier") or gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID,
                "hops": list(meta.get("hops") or []),
                "error": str(exc),
            })
            continue

        running = bool(raw_status.get("running", False))
        pid_raw = raw_status.get("pid")
        pid = pid_raw if (running and isinstance(pid_raw, int) and not isinstance(pid_raw, bool)) else None
        holders_raw = raw_status.get("active_holder_count")
        active_holder_count = (
            int(holders_raw)
            if (running and isinstance(holders_raw, int) and not isinstance(holders_raw, bool))
            else 0
        )
        chain_digest = raw_status.get("chain_digest_sha256") or meta.get("chain_digest_sha256")
        custody_tier = (
            raw_status.get("custody_tier")
            or meta.get("custody_tier")
            or gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID
        )
        stale = bool(raw_status.get("stale", False)) and not running
        revoked = bool(raw_status.get("revoked", False))
        hops_raw = raw_status.get("hops") or meta.get("hops") or []
        hop_ids = [str(item) for item in hops_raw] if isinstance(hops_raw, list) else []

        policy_err = raw_status.get("error")
        if isinstance(policy_err, str) and policy_err:
            pool_errors.append(f"{pool_id}: {policy_err}")
        elif revoked:
            pool_warnings.append(f"{pool_id}: revoked")
        elif stale:
            pool_warnings.append(f"{pool_id}: stale pool state")

        row_doc: dict[str, Any] = {
            "pool_id": pool_id,
            "configured": pool_id in configured_ids,
            "running": running,
            "stale": stale,
            "revoked": revoked,
            "pid": pid,
            "active_holder_count": active_holder_count,
            "chain_digest_sha256": chain_digest,
            "custody_tier": str(custody_tier),
            "hops": hop_ids,
        }
        if isinstance(policy_err, str) and policy_err:
            row_doc["error"] = policy_err
            if isinstance(raw_status.get("reason_code"), str):
                row_doc["reason_code"] = raw_status["reason_code"]
        pool_rows.append(row_doc)

    running_pids = [row["pid"] for row in pool_rows if row["running"] and isinstance(row["pid"], int)]
    running_count = sum(1 for row in pool_rows if row["running"])
    total_holders = sum(int(row["active_holder_count"]) for row in pool_rows)

    if pool_errors:
        status_level = "error"
        detail: str | None = "; ".join(pool_errors)
        has_error = True
    elif pool_warnings:
        status_level = "warn"
        detail = "; ".join(pool_warnings)
        has_error = False
    else:
        status_level = "ok"
        detail = None
        has_error = False

    row: dict[str, Any] = {
        "name": "gateway_pools",
        "status": status_level,
        "count": len(pool_rows),
        "running_count": running_count,
        "running_pids": running_pids,
        "active_holders": total_holders,
        "pools": pool_rows,
        **({"detail": detail} if detail else {}),
    }
    return row, has_error


def _collect_profile_slots_check(csk_home: Path) -> tuple[dict[str, Any], bool]:
    """Return a strictly read-only inventory of profile slots via ``profile_slots.list_slots()``."""
    from . import profile_slots

    env_dir = csk_home / "environments"
    slots_dir = profile_slots.slots_root(csk_home)
    slot_own_dir = profile_slots.slot_ownership_root(csk_home)
    try:
        if os.path.lexists(csk_home):
            if stat.S_ISLNK(csk_home.lstat().st_mode):
                raise profile_slots.ProfileSlotError(
                    "slot_store_untrusted",
                    f"manager home must not be a symlink: {csk_home}",
                )
            if os.path.lexists(env_dir) and stat.S_ISLNK(env_dir.lstat().st_mode):
                raise profile_slots.ProfileSlotError(
                    "slot_store_untrusted",
                    f"environments directory must not be a symlink: {env_dir}",
                )
            if os.path.lexists(slot_own_dir) and stat.S_ISLNK(slot_own_dir.lstat().st_mode):
                raise profile_slots.ProfileSlotError(
                    "slot_store_untrusted",
                    f"slot-ownership directory must not be a symlink: {slot_own_dir}",
                )
        if not os.path.lexists(csk_home) or not os.path.lexists(env_dir) or not os.path.lexists(slots_dir):
            slots: list[profile_slots.SlotInfo] = []
            orphans: list[Path] = []
        else:
            slots = profile_slots.list_slots(csk_home)
            orphans = profile_slots.iter_orphan_slot_dirs(csk_home)
    except (profile_slots.ProfileSlotError, OSError, ValueError) as exc:
        return (
            {
                "name": "profile_slots",
                "status": "error",
                "total_count": 0,
                "leased_count": 0,
                "idle_ephemeral_count": 0,
                "auth_modes": {},
                "slots": [],
                "detail": str(exc),
            },
            True,
        )

    leased_count = sum(1 for item in slots if item.leased)
    idle_ephemeral_count = sum(1 for item in slots if item.ephemeral and not item.leased)
    auth_mode_counts: dict[str, int] = {}
    for item in slots:
        auth_mode_counts[item.slot_auth_mode] = auth_mode_counts.get(item.slot_auth_mode, 0) + 1

    if orphans:
        orphan_refs = [
            f"{p.parent.name}@{p.name}" if p.parent != slots_dir else p.name
            for p in orphans
        ]
        return (
            {
                "name": "profile_slots",
                "status": "error",
                "total_count": len(slots),
                "leased_count": leased_count,
                "idle_ephemeral_count": idle_ephemeral_count,
                "auth_modes": dict(sorted(auth_mode_counts.items())),
                "slots": [item.to_dict() for item in slots],
                "orphan_slots": orphan_refs,
                "detail": f"slot_metadata_missing: orphan slot directories without slot.json ({', '.join(orphan_refs)})",
            },
            True,
        )

    return (
        {
            "name": "profile_slots",
            "status": "ok",
            "total_count": len(slots),
            "leased_count": leased_count,
            "idle_ephemeral_count": idle_ephemeral_count,
            "auth_modes": dict(sorted(auth_mode_counts.items())),
            "slots": [item.to_dict() for item in slots],
        },
        False,
    )


def collect_doctor_report(
    *,
    include_all: bool = False,
    probe_sandbox: bool = False,
) -> tuple[dict[str, Any], int]:
    """Collect strictly read-only health checks across config, store, harnesses, shims, and recovery."""
    checks: list[dict[str, Any]] = []
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg: config.GlobalConfig | None = None
    has_policy_error = False
    has_drift = False

    # 1. Configuration & posture
    try:
        cfg = config.load_config(cfg_path, quiet=True)
    except (config.ConfigError, OSError, ValueError) as exc:
        has_policy_error = True
        checks.append({
            "name": "config",
            "status": "error",
            "path": str(cfg_path),
            "detail": str(exc),
        })
    else:
        posture_rows = status.security_posture_rows(cfg)
        checks.append({
            "name": "config",
            "status": "ok",
            "path": str(cfg.path),
            "user_file_exists": not cfg.user_file_was_missing,
            "schema_version": cfg.schema_version,
            "security_posture": cfg.security_posture,
            "posture_rows": posture_rows,
        })

    # 2. Manager home & store
    store_detail: dict[str, Any] = {
        "name": "store",
        "status": "ok",
        "home": str(csk_home),
        "home_exists": os.path.lexists(csk_home),
    }
    if os.path.lexists(csk_home):
        try:
            info = csk_home.lstat()
        except OSError as exc:
            has_policy_error = True
            store_detail["status"] = "error"
            store_detail["detail"] = str(exc)
        else:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                has_policy_error = True
                store_detail["status"] = "error"
                store_detail["detail"] = "manager home must be a real directory, not a symlink"
            elif os.name == "posix" and (info.st_mode & 0o022):
                store_detail["status"] = "warn"
                store_detail["detail"] = f"manager home is group/world-writable; run chmod go-w {csk_home}"
    if cfg is not None:
        store_detail["skills_root"] = str(cfg.skills_root)
        store_detail["skills_root_exists"] = cfg.skills_root.is_dir()
    checks.append(store_detail)

    # 3. Pending transaction recovery (strictly read-only, no lock creation)
    engine = transactions.TransactionEngine(csk_home)
    pending_ids: list[str] = []
    recovery_error: str | None = None
    try:
        pending_ids = engine.pending_transaction_ids()
    except (transactions.TransactionError, OSError, ValueError) as exc:
        recovery_error = str(exc)
    if recovery_error is not None:
        has_drift = True
        checks.append({
            "name": "recovery",
            "status": "error",
            "detail": recovery_error,
        })
    elif pending_ids:
        has_drift = True
        checks.append({
            "name": "recovery",
            "status": "drift",
            "pending_transactions": pending_ids,
            "detail": f"unfinished transactions present; run csk recover --dry-run",
        })
    else:
        checks.append({
            "name": "recovery",
            "status": "ok",
            "pending_transactions": [],
        })

    # 4. Available harnesses
    harness_rows: list[dict[str, Any]] = []
    for env_id, adapter in sorted(ADAPTERS.items()):
        located = shutil.which(adapter.executable)
        harness_rows.append({
            "harness": HARNESS_SHORT_NAMES[env_id],
            "env_id": env_id,
            "executable": adapter.executable,
            "available": located is not None,
            "path": located,
        })
    checks.append({
        "name": "harnesses",
        "status": "ok" if any(row["available"] for row in harness_rows) else "warn",
        "harnesses": harness_rows,
    })

    # 5. PATH / dispatch shims conflicts (read-only)
    shims_path = dispatch.shims_dir(csk_home)
    path_entries = [Path(entry) for entry in os.environ.get("PATH", "").split(os.pathsep) if entry]
    on_path = any(_same_dir(entry, shims_path) for entry in path_entries)
    conflicts: list[dict[str, str]] = []
    if shims_path.is_dir() and not shims_path.is_symlink():
        try:
            shim_names = sorted(
                entry.name
                for entry in shims_path.iterdir()
                if entry.is_file() and not entry.name.startswith(".")
            )
        except OSError:
            shim_names = []
        for shim_name in shim_names:
            first_hit = shutil.which(shim_name)
            if first_hit is not None and not _same_dir(Path(first_hit).parent, shims_path):
                conflicts.append({
                    "command": shim_name,
                    "shadowed_by": first_hit,
                    "shim": str(shims_path / shim_name),
                })
    checks.append({
        "name": "path_shims",
        "status": "warn" if conflicts else "ok",
        "shims_dir": str(shims_path),
        "shims_dir_exists": shims_path.is_dir(),
        "on_path": on_path,
        "conflicts": conflicts,
    })

    # 6. Installed profiles (read-only)
    if os.name == "posix":
        env_dir = csk_home / "environments"
        profiles_dir = env_dir / "profiles"
        if (os.path.lexists(env_dir) and not _is_real_dir(env_dir)) or (
            os.path.lexists(profiles_dir) and not _is_real_dir(profiles_dir)
        ):
            has_policy_error = True
            checks.append({
                "name": "profiles",
                "status": "error",
                "detail": "environment_store_untrusted: environments/profiles must be a real directory, not a symlink",
            })
        elif _is_real_dir(profiles_dir):
            from . import agent_profiles
            try:
                profile_rows = agent_profiles._profile_status_rows(csk_home, None)
            except (ValueError, OSError, config.ConfigError) as exc:
                exc_exit, _ = classify_exception(exc)
                if exc_exit == EXIT_DRIFT:
                    has_drift = True
                    prof_status = "drift"
                else:
                    has_policy_error = True
                    prof_status = "error"
                checks.append({
                    "name": "profiles",
                    "status": prof_status,
                    "detail": str(exc),
                })
            else:
                checks.append({
                    "name": "profiles",
                    "status": "ok",
                    "count": len(profile_rows),
                    "profiles": [{"name": row["name"], "pin": row["pin"], "current": row["current"]} for row in profile_rows],
                })

    # 7. Registered projects & build-ssh scopes (when --all or configured)
    if cfg is not None and (include_all or cfg.projects):
        project_rows: list[dict[str, Any]] = []
        for alias, proj in sorted(cfg.projects.items()):
            exists = proj.path.is_dir()
            has_manifest = exists and (proj.path / manifest.MANIFEST_NAME).is_file()
            project_rows.append({
                "alias": alias,
                "path": str(proj.path),
                "exists": exists,
                "skillfile_present": has_manifest,
            })
        checks.append({
            "name": "projects",
            "status": "warn" if any(not r["exists"] for r in project_rows) else "ok",
            "projects": project_rows,
        })

    if cfg is not None and (include_all or cfg.build_ssh):
        checks.append({
            "name": "build_ssh",
            "status": "ok",
            "scopes": [rule.scope for rule in sorted(cfg.build_ssh, key=lambda r: r.scope)],
            "summary": build_ssh.doctor(cfg.build_ssh, None, config_status=None) if include_all else None,
        })

    legacy_claude_env = cfg.extensions.get("claude_env") if cfg is not None else None
    if isinstance(legacy_claude_env, dict) and legacy_claude_env:
        checks.append({
            "name": "legacy_claude_env",
            "status": "warn",
            "keys": sorted(legacy_claude_env),
            "detail": (
                "deprecated extensions.claude_env is configured; migrate to launch-defaults.json "
                "(csk config set defaults.launch.claude.env.<KEY> <VAL>)"
            ),
        })

    # 8. Configured network gateways (strictly offline, read-only: 0 network, 0 writes)
    if cfg is not None and (
        include_all
        or cfg.network.gateways
        or cfg.network.chains
        or cfg.network.gateway is not None
        or cfg.network.route in {"gateway", "proxy"}
    ):
        from . import gateway_chain, gateway_config, gateway_keychain

        store = gateway_keychain.GatewayCredentialStore(csk_home, posture=cfg.security_posture)
        gw_rows: list[dict[str, Any]] = []
        gw_errors: list[str] = []
        gw_warnings: list[str] = []

        sys_gws_gw = (
            gateway_config._read_system_policy_gateways()
            if cfg.security_posture == "hardened"
            else None
        )
        for gw_id, raw_gw in sorted(cfg.network.gateways.items()):
            gw_from_sys = (
                bool(isinstance(sys_gws_gw, dict) and sys_gws_gw.get(gw_id) == raw_gw)
                if sys_gws_gw is not None
                else None
            )
            try:
                prof = gateway_config.parse_gateway_profile(
                    gw_id,
                    raw_gw,
                    posture=cfg.security_posture,
                    from_system_policy=gw_from_sys,
                )
            except gateway_config.GatewayConfigError as exc:
                gw_errors.append(f"{gw_id}: {exc}")
                gw_rows.append({
                    "id": gw_id,
                    "config_valid": False,
                    "config_error": str(exc),
                })
                continue
            meta = store.inspect_metadata_offline(prof, check_backend=False)
            row: dict[str, Any] = {
                "id": prof.id,
                "url": prof.url,
                "auth_mode": prof.auth.mode,
                "config_valid": True,
                "config_error": None,
                **meta.to_dict(),
            }
            if not meta.healthy:
                gw_errors.append(f"{prof.id}: {meta.issue or 'custody_unhealthy'}")
            elif prof.auth.mode != "none":
                if meta.revoked:
                    gw_warnings.append(f"{prof.id}: revoked (epoch {meta.epoch})")
                elif not meta.authenticated:
                    gw_warnings.append(f"{prof.id}: not authenticated")
                elif meta.expired:
                    gw_warnings.append(f"{prof.id}: access token expired")
                elif meta.storage_tier == "tier1_file":
                    gw_warnings.append(f"{prof.id}: using Tier 1 file credential fallback")
            gw_rows.append(row)

        if not gw_errors:
            try:
                parsed_gws, parsed_aliases = gateway_config.validate_gateway_layer(
                    cfg.network.gateways,
                    cfg.network.gateway_aliases,
                    posture=cfg.security_posture,
                    system_gateways=sys_gws_gw,
                )
                if cfg.network.chains:
                    validated_chains = gateway_config.load_gateway_chains_from_config(
                        cfg,
                        profiles=parsed_gws,
                        aliases=parsed_aliases,
                        require_hop_targets=True,
                    )
                    for chain_cfg in validated_chains.values():
                        gateway_chain.validate_gateway_chain(
                            chain_cfg,
                            parsed_gws,
                            parsed_aliases,
                            min_custody_tier=cfg.security_min_custody_tier,
                        )
                gateway_config.resolve_network_route(cfg)
            except (gateway_config.GatewayConfigError, gateway_chain.GatewayChainError) as exc:
                gw_errors.append(str(exc))

        if gw_errors:
            has_policy_error = True
            gw_status = "error"
            gw_detail: str | None = "; ".join(gw_errors)
        elif gw_warnings:
            gw_status = "warn"
            gw_detail = "; ".join(gw_warnings)
        else:
            gw_status = "ok"
            gw_detail = None

        checks.append({
            "name": "gateways",
            "status": gw_status,
            "route": cfg.network.route,
            "default_gateway": cfg.network.gateway,
            "gateways": gw_rows,
            **({"detail": gw_detail} if gw_detail else {}),
        })

    # 9. Registered catalogs & offline gateway-template drift (0 network, 0 writes)
    if cfg is not None and (include_all or cfg.catalogs):
        from . import catalog as catalog_mod

        try:
            cat_check = catalog_mod.collect_catalog_doctor_summary(cfg, csk_home)
        except (catalog_mod.CatalogError, OSError, ValueError) as exc:
            has_policy_error = True
            checks.append({
                "name": "catalogs",
                "status": "error",
                "count": len(cfg.catalogs),
                "catalogs": [],
                "drifted_gateways": [],
                "detail": str(exc),
            })
        else:
            if cat_check["status"] == "error":
                has_policy_error = True
            elif cat_check["status"] == "drift":
                has_drift = True
            checks.append(cat_check)

    # 10. Local models registry & offline health (0 network, 0 writes, 0 spawns)
    if cfg is not None:
        from . import local_models as local_models_mod

        if include_all or local_models_mod.has_configured_local_models_offline(csk_home, cfg):
            try:
                lm_check = local_models_mod.collect_local_models_doctor_summary(cfg, csk_home)
            except (local_models_mod.LocalModelError, OSError, ValueError) as exc:
                has_policy_error = True
                checks.append({
                    "name": "local_models",
                    "status": "error",
                    "allow_local_models": False,
                    "sensitive_egress": bool(cfg.network.sensitive_egress),
                    "containment": local_models_mod.TIER1_CONTAINMENT_LABEL,
                    "count": 0,
                    "models": [],
                    "detail": str(exc),
                })
            else:
                if lm_check["status"] == "error":
                    has_policy_error = True
                checks.append(lm_check)

    # 11. Credential custody tier & minimum policy floor (strictly offline, read-only)
    custody_check, custody_err = _collect_custody_tier_check(cfg)
    if custody_err:
        has_policy_error = True
    checks.append(custody_check)

    # 12. Tier 2 OS sandbox runtime availability check (static zero-spawn by default; live kernel probe with --all or --probe-sandbox)
    sandbox_check, sandbox_err = _collect_sandbox_runtime_check(
        cfg,
        live=bool(include_all or probe_sandbox),
    )
    if sandbox_err:
        has_policy_error = True
    checks.append(sandbox_check)

    # 13. Configured/running shared_pool gateway sidecars (read-only, never starts pools)
    pools_check, pools_err = _collect_gateway_pools_check(cfg, csk_home)
    if pools_err:
        has_policy_error = True
    checks.append(pools_check)

    # 14. Profile slots inventory (read-only)
    slots_check, slots_err = _collect_profile_slots_check(csk_home)
    if slots_err:
        has_policy_error = True
    checks.append(slots_check)

    exit_code = EXIT_POLICY if has_policy_error else (EXIT_DRIFT if has_drift else EXIT_OK)
    report = {
        "ok": exit_code == EXIT_OK,
        "exit_code": exit_code,
        "checks": checks,
    }
    return report, exit_code


def render_doctor_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    for check in report["checks"]:
        name = check["name"]
        level = check["status"]
        detail = check.get("detail")
        if name == "config":
            suffix = f" ({terminal_text(detail)})" if detail else f" ({terminal_text(check.get('path', ''))}, posture={check.get('security_posture', 'unknown')})"
            lines.append(f"[{level}] config{suffix}")
        elif name == "store":
            suffix = f" ({terminal_text(detail)})" if detail else f" ({terminal_text(check.get('home', ''))})"
            lines.append(f"[{level}] store{suffix}")
        elif name == "recovery":
            pending = check.get("pending_transactions", [])
            if pending:
                lines.append(f"[{level}] recovery: {len(pending)} pending transaction(s): {terminal_text(', '.join(pending))}")
            elif detail:
                lines.append(f"[{level}] recovery: {terminal_text(detail)}")
            else:
                lines.append(f"[{level}] recovery: clean")
        elif name == "harnesses":
            available = [row["harness"] for row in check["harnesses"] if row["available"]]
            missing = [row["harness"] for row in check["harnesses"] if not row["available"]]
            lines.append(
                f"[{level}] harnesses: available={', '.join(available) or 'none'}; missing={', '.join(missing) or 'none'}"
            )
        elif name == "path_shims":
            conflicts = check.get("conflicts", [])
            lines.append(
                f"[{level}] path_shims: {terminal_text(check['shims_dir'])} "
                f"(on_path={'yes' if check['on_path'] else 'no'}, conflicts={len(conflicts)})"
            )
            for item in conflicts:
                lines.append(
                    f"  conflict: {terminal_text(item['command'])} shadowed by {terminal_text(item['shadowed_by'])}"
                )
        elif name == "profiles":
            if detail:
                lines.append(f"[{level}] profiles: {terminal_text(detail)}")
            else:
                lines.append(f"[{level}] profiles: {check['count']} installed")
        elif name == "projects":
            missing_projects = [row["alias"] for row in check["projects"] if not row["exists"]]
            lines.append(
                f"[{level}] projects: {len(check['projects'])} registered"
                + (f" (missing: {terminal_text(', '.join(missing_projects))})" if missing_projects else "")
            )
        elif name == "build_ssh":
            lines.append(f"[{level}] build_ssh: {len(check['scopes'])} scope(s)")
            if check.get("summary"):
                for row in str(check["summary"]).splitlines():
                    lines.append("  " + terminal_text(row))
        elif name == "legacy_claude_env":
            lines.append(f"[{level}] legacy_claude_env: {terminal_text(detail or '')}")
        elif name == "gateways":
            gw_items = check.get("gateways", [])
            suffix = f" ({terminal_text(detail)})" if detail else ""
            lines.append(f"[{level}] gateways: {len(gw_items)} configured{suffix}")
            for item in gw_items:
                if not item.get("config_valid"):
                    lines.append(
                        f"  {terminal_text(item['id'])}: invalid ({terminal_text(item.get('config_error') or '')})"
                    )
                else:
                    state = (
                        "revoked"
                        if item.get("revoked")
                        else (
                            "expired"
                            if (item.get("authenticated") and item.get("expired"))
                            else ("authenticated" if item.get("authenticated") else "unauthenticated")
                        )
                    )
                    lines.append(
                        f"  {terminal_text(item['id'])}: {state} "
                        f"(epoch={item.get('epoch', 0)}, tier={terminal_text(item.get('storage_tier', 'unknown'))})"
                    )
        elif name == "catalogs":
            cat_items = check.get("catalogs", [])
            drifted_gws = check.get("drifted_gateways", [])
            suffix = f" ({terminal_text(detail)})" if detail else ""
            lines.append(f"[{level}] catalogs: {len(cat_items)} configured{suffix}")
            for item in cat_items:
                tpl_flag = "templates=on" if item.get("allow_gateway_templates") else "templates=off"
                snap_flag = "ok" if item.get("snapshot_present") else "missing"
                drift_part = f", drift={item['drifted_gateways']}" if item.get("drifted_gateways") else ""
                lines.append(
                    f"  {terminal_text(item['name'])}: snapshot={snap_flag}, {tpl_flag}{drift_part}"
                )
            for drift_item in drifted_gws:
                lines.append(
                    f"  drift: gateway {terminal_text(drift_item['gateway_id'])} "
                    f"({terminal_text(drift_item.get('template_ref', ''))})"
                )
        elif name == "local_models":
            lm_items = check.get("models", [])
            allow_flag = "enabled" if check.get("allow_local_models") else "disabled"
            containment = str(check.get("containment") or "")
            suffix = f" ({terminal_text(detail)})" if detail else ""
            lines.append(
                f"[{level}] local_models: {len(lm_items)} configured, "
                f"allow_local_models={allow_flag}, containment={terminal_text(containment)}{suffix}"
            )
            for item in lm_items:
                pinned_part = ", admin_pinned" if item.get("admin_pinned") else ""
                issue_part = f", issue={terminal_text(item['issue'])}" if item.get("issue") else ""
                lines.append(
                    f"  {terminal_text(item['id'])}: engine={terminal_text(item['engine'])}, "
                    f"lifecycle={terminal_text(item['lifecycle'])}, state={terminal_text(item['state'])}, "
                    f"holders={item.get('live_holders', 0)}{pinned_part}{issue_part}"
                )
        elif name == "custody_tier":
            tier = str(check.get("custody_tier") or "unknown")
            min_tier = check.get("min_custody_tier")
            parts: list[str] = []
            if min_tier:
                parts.append(f"min_custody_tier={terminal_text(min_tier)}")
            if detail:
                parts.append(terminal_text(detail))
            suffix = f" ({'; '.join(parts)})" if parts else ""
            lines.append(f"[{level}] custody_tier: {terminal_text(tier)}{suffix}")
        elif name == "sandbox_runtime":
            avail_label = "available" if check.get("available") else "unavailable"
            driver = str(check.get("driver") or "none")
            tier = str(check.get("tier") or "none")
            probe_mode = str(check.get("probe_mode") or "static")
            reason = check.get("reason_code")
            extra_parts = [
                f"driver={terminal_text(driver)}",
                f"tier={terminal_text(tier)}",
                f"probe={terminal_text(probe_mode)}",
            ]
            if reason:
                extra_parts.append(f"reason={terminal_text(reason)}")
            if detail:
                extra_parts.append(terminal_text(detail))
            lines.append(f"[{level}] sandbox_runtime: {avail_label} ({', '.join(extra_parts)})")
        elif name == "gateway_pools":
            pool_items = check.get("pools", [])
            running_count = int(check.get("running_count", 0))
            active_holders = int(check.get("active_holders", 0))
            suffix = f" ({terminal_text(detail)})" if detail else ""
            lines.append(
                f"[{level}] gateway_pools: {len(pool_items)} configured/running "
                f"(running={running_count}, holders={active_holders}){suffix}"
            )
            for item in pool_items:
                pool_id = terminal_text(item.get("pool_id", ""))
                if item.get("error"):
                    lines.append(f"  {pool_id}: error ({terminal_text(item['error'])})")
                    continue
                state = (
                    "running"
                    if item.get("running")
                    else ("stale" if item.get("stale") else "stopped")
                )
                pid_part = f"pid={item['pid']}, " if item.get("pid") is not None else ""
                digest = item.get("chain_digest_sha256")
                digest_part = f", chain_digest={terminal_text(str(digest)[:16])}" if digest else ""
                tier = terminal_text(item.get("custody_tier") or "unknown")
                holders = int(item.get("active_holder_count", 0))
                lines.append(
                    f"  {pool_id}: {state} ({pid_part}holders={holders}, custody_tier={tier}{digest_part})"
                )
        elif name == "profile_slots":
            if detail:
                lines.append(f"[{level}] profile_slots: {terminal_text(detail)}")
            else:
                total_count = int(check.get("total_count", 0))
                leased_count = int(check.get("leased_count", 0))
                idle_eph = int(check.get("idle_ephemeral_count", 0))
                modes = check.get("auth_modes")
                modes_str = (
                    ", ".join(f"{terminal_text(k)}={v}" for k, v in sorted(modes.items()))
                    if isinstance(modes, dict) and modes
                    else "none"
                )
                lines.append(
                    f"[{level}] profile_slots: {total_count} total, {leased_count} leased, "
                    f"{idle_eph} idle ephemeral (auth_modes={modes_str})"
                )
                for item in check.get("slots", []):
                    ref = terminal_text(item.get("ref", ""))
                    harnesses = item.get("leased_harnesses") or []
                    state = (
                        f"leased({','.join(terminal_text(h) for h in harnesses)})"
                        if item.get("leased")
                        else "idle"
                    )
                    mode = terminal_text(item.get("slot_auth_mode", "unknown"))
                    eph = "yes" if item.get("ephemeral") else "no"
                    lines.append(f"  {ref}: {state} (auth_mode={mode}, ephemeral={eph})")
    return "\n".join(lines)
