"""Aggregate profile login readiness without promoting activation or account state."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from . import agent_env
from .agent_env_adapters import ADAPTERS, credential_policy, login_readiness
from .agent_env_origin import origin
from .agent_profiles import _list, _locations, _registration, load_profile
from .agent_profiles_store import ProfileError
from .exit_codes import is_non_interactive
from .identifiers import is_valid_identifier


def _observation(home: Path, name: str, env_id: str, *, repair: bool) -> dict[str, Any]:
    row = {"environment": env_id, "current": False, "login": "unknown", "next_action": "inspect"}
    try:
        data = load_profile(home, name, env_id)
        path = agent_env.managed_home(home, env_id, name)
        agent_env.resolve_environment(home, env_id, name, repair=repair)
        previous, _ = agent_env._ownership(home, path, agent_env._state(home, name, env_id), False)
        source, _ = origin(home, path, env_id, data, previous)
        record, link, store = credential_policy(env_id, name, agent_env._settings(home), source)
        row.update(current=True, **login_readiness(path, record, link, store))
        if row["login"] == "present":
            row["next_action"] = "none"
        elif row["login"] == "absent":
            row["next_action"] = "home-login" if record["isolation"] == "isolated" else "native-login"
    except (ValueError, OSError) as exc:
        row["error"] = getattr(exc, "code", None) or str(exc).split(" ")[0]
    return row


def prepare(home: Path, args: Any) -> int:
    from . import catalog
    from .agent_profiles import (
        _PreLockConsent,
        _effective_slot_requirement,
        _load_config,
        _manifest_digest_for_pkg,
        _publish,
        _resolve_and_finalize_lock,
        _resolve_profile_source,
    )
    from .agent_profiles_store import ident
    from .locking import ManagerHomeLock
    cfg = _load_config(home)
    interactive = not is_non_interactive(args, stdin=sys.stdin, stdout=sys.stdout)
    operand = args.source_or_name
    try:
        regs, _, _ = _locations(home)
        names = _list(regs)
    except FileNotFoundError:
        names = []
    name = operand if operand in names else None
    explicit = any(operand.startswith(x) for x in ("/", "./", "../", "https://", "ssh://", "git@"))
    is_catalog_ref = name is None and catalog.looks_like_catalog_ref(operand, cfg)
    if name is None and (explicit or is_catalog_ref):
        pre_src, pre_resolved_cat = _resolve_profile_source(home, cfg, operand, {})
        matches = [n for n in names if _registration(regs, n)["source"] == pre_src]
        if len(matches) > 1:
            raise ProfileError("profile_name_ambiguous")
        name = matches[0] if matches else None
        if name is None and interactive:
            pre_packages, pre_lock, _ = _resolve_and_finalize_lock(home, cfg, pre_src, [], updating=False)
            pre_root = next(
                p for p in pre_packages if p.member["kind"] == "context" and p.member["name"] == pre_lock["root"]
            )
            pre_name = ident(pre_lock["root"])
            pre_manifest_digest = _manifest_digest_for_pkg(pre_root)
            slot, slot_mode, candidate_tpl = _effective_slot_requirement(pre_root.manifest, pre_resolved_cat)
            slot_catalog_id = pre_resolved_cat.catalog if pre_resolved_cat is not None else "_direct"
            pre_slot_res = None
            if slot is not None:
                pre_slot_res = catalog.resolve_gateway_slot(
                    cfg,
                    home,
                    catalog_id=slot_catalog_id,
                    profile_name=pre_name,
                    slot=slot,
                    gateway_mode=slot_mode,
                    template=candidate_tpl,
                    bind_gateways={},
                    confirm_gateway_digest=None,
                    non_interactive=False,
                    dry_run=False,
                    commit=False,
                    lock_held=False,
                )
            with ManagerHomeLock(home) as lock:
                from .transactions import TransactionEngine
                TransactionEngine(home).require_recovered(lock)
                cfg = _load_config(home)
                src, resolved_cat = _resolve_profile_source(home, cfg, operand, {})
                if src != pre_src:
                    raise ProfileError("workspace_trust_binding_conflict")
                consent = _PreLockConsent(
                    profile_name=pre_name,
                    manifest_digest=pre_manifest_digest,
                    slot=slot,
                    slot_mode=(slot_mode if slot is not None else None),
                    catalog_id=(resolved_cat.catalog if resolved_cat is not None else slot_catalog_id),
                    resolved_cat=resolved_cat,
                    pre_slot_res=pre_slot_res,
                    bind_gateways={},
                    confirm_digest=None,
                    final_slot_res=pre_slot_res,
                )
                name = _publish(
                    home,
                    cfg,
                    src,
                    None,
                    [],
                    held=lock,
                    catalog_id=(resolved_cat.catalog if resolved_cat is not None else None),
                    gateway_slot=slot,
                    gateway_mode=(slot_mode if slot is not None else None),
                    slot_consent=consent,
                )
    elif name is None and not is_valid_identifier(operand):
        raise ProfileError("profile_source_invalid")
    if not name:
        print(json.dumps({"profile": None, "participation": "unknown", "next_action": "install"}))
        return 1
    active = set(cfg.default_agents)
    for key in ADAPTERS:
        if agent_env.managed_home(home, key, name).exists():
            active.add(key)
    rows = []
    cancelled = False
    for key in sorted(active.intersection(ADAPTERS)):
        row = _observation(home, name, key, repair=interactive)
        if interactive and not cancelled and row["next_action"] == "home-login":
            try:
                from .agent_login import login
                rc = login(home, key, name)
                if rc not in (0, None):
                    cancelled = rc in (130, -2)
                    row["error"] = "login_cancelled" if cancelled else "login_failed"
            except KeyboardInterrupt:
                cancelled = True
            except (ValueError, OSError):
                row["error"] = "login_failed"
            observed = _observation(home, name, key, repair=False)
            row.update(observed)
        rows.append(row)
    print(json.dumps({"profile": name, "participation": "known" if rows else "unknown", "rows": rows,
                      "cancelled": cancelled}, sort_keys=True))
    return int(cancelled or not rows or any(not r["current"] or r["login"] != "present" or bool(r.get("error")) for r in rows))
