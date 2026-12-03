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
from .agent_profiles_graph import declaration
from .agent_profiles_store import ProfileError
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
    from .agent_profiles import _load_config, _publish
    from .locking import ManagerHomeLock
    cfg = _load_config(home)
    interactive = (not args.non_interactive and sys.stdin.isatty() and sys.stdout.isatty()
                   and not {"CI", "CSK_HEADLESS", "GITHUB_ACTIONS"}.intersection(os.environ))
    operand = args.source_or_name
    try:
        regs, _, _ = _locations(home)
        names = _list(regs)
    except FileNotFoundError:
        names = []
    name = operand if operand in names else None
    explicit = any(operand.startswith(x) for x in ("/", "./", "../", "https://", "ssh://", "git@"))
    if name is None and explicit:
        src = declaration(operand, {})
        matches = [n for n in names if _registration(regs, n)["source"] == src]
        if len(matches) > 1:
            raise ProfileError("profile_name_ambiguous")
        name = matches[0] if matches else None
        if name is None and interactive:
            with ManagerHomeLock(home) as lock:
                name = _publish(home, cfg, src, None, [], held=lock)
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
