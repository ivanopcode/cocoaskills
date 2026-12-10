"""Read-only machine health summary for ``csk doctor``."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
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


def collect_doctor_report(*, include_all: bool = False) -> tuple[dict[str, Any], int]:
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
    if os.name == "posix" and (csk_home / "environments" / "profiles").is_dir():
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
    return "\n".join(lines)
