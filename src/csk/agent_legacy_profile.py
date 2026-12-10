"""First-use conversion of retained legacy global skills into the builtin default profile."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import config, global_install, install_marker, installer, protocol_json
from .agent_profiles_store import ProfileError, checked_dir, ident, protected
from .locking import ManagerHomeLock


def local_tree() -> dict[str,bytes]:
    return {"agent-context.json": b'{"schema_version": 1, "name": "default", "version": "0.0.0"}\n'}


def inventory(home: Path) -> dict[str, dict[str,Any]]:
    base=global_install.global_skills_root(home)
    try:
        protected(base.parent,True)
        protected(base,True)
        candidates=sorted(p for p in base.iterdir() if not p.name.startswith("."))
    except FileNotFoundError:
        candidates=[]
    if not candidates and not os.path.lexists(global_install.global_skillfile(home)):
        return {}
    declarations={}
    if os.path.lexists(global_install.global_skillfile(home)):
        try:
            protected(global_install.global_skillfile(home),False)
            manifest=global_install.load_manifest(home)
            declarations={d.name:d.git for d in manifest.skills}
        except (ValueError,OSError,RuntimeError) as exc:
            raise ProfileError("environment_import_lossy","global declaration unreadable") from exc
    missing=set(declarations)-{p.name for p in candidates}
    if missing:
        raise ProfileError("environment_import_lossy", f"missing install record for {sorted(missing)[0]}")
    result={}
    for src in candidates:
        name=ident(src.name)
        try:
            protected(src,True)
            marker_file=src/".csk-install.json"
            protected(marker_file,False)
            marker=install_marker.read_install_marker(protocol_json.read_bytes(marker_file,follow_symlinks=False))
            if (isinstance(marker,install_marker.InstallMarkerV5) or marker.name!=name or marker.substituted or
                    not marker.git or declarations.get(name,marker.git)!=marker.git):
                raise ValueError("unrepresentable installed provenance")
            if (marker.files != installer._installed_context_files(src) or
                    marker.content_sha256 != installer.installed_context_sha256(src)):
                raise ValueError("installed content drift")
            entry: dict[str,Any]={"git":marker.git, "revision":marker.commit}
            if marker.activation is None:
                entry["mode"] = "full"
            elif marker.activation.context and not marker.activation.commands:
                entry["mode"] = "context"
            elif marker.activation.context:
                entry.update(mode="full", commands=list(marker.activation.commands))
            else:
                entry.update(mode="runtime", commands=list(marker.activation.commands))
            result[name]=entry
        except (OSError, ValueError, RuntimeError) as exc:
            raise ProfileError("environment_import_lossy", f"unverifiable global skill {name}") from exc
    return result


def ensure_default(home: Path) -> None:
    from .agent_profiles import _load_config, _locations, _publish, _registration
    from .agent_config import plan_knob
    if not os.path.lexists(home/"global"):
        return
    protected(home,True)
    protected(home/"global",True)
    # Read-only pre-check: avoid creating .lock when default already exists or no legacy skills need migration.
    try:
        regs,_,_=_locations(home)
        if _registration(regs,"default") is not None:
            return
    except FileNotFoundError:
        pass
    except ProfileError as exc:
        if exc.code!="profile_unknown":
            raise
    if not inventory(home):
        return
    with ManagerHomeLock(home) as held:
        try:
            regs,_,_=_locations(home)
            existing=_registration(regs,"default")
        except FileNotFoundError:
            existing=None
        except ProfileError as exc:
            if exc.code!="profile_unknown":
                raise
            existing=None
        if existing is not None:
            return
        skills=inventory(home)
        if not skills:
            return
        cfg=_load_config(home)
        extra=plan_knob("current_profile","default") if not cfg.environments.get("current_profile") else {}
        _publish(home,cfg,{"local":"default","skills":skills},"default",[],held=held,extra=extra)
