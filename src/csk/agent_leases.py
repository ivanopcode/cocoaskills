"""Durable external reservation requests; positive bind/release require manager observations."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

from . import config, protocol_json
from .agent_env_validation import _validator
from .locking import LockError, ManagerHomeLock
from .transactions import TransactionEngine

TERMINAL = {"released", "broken"}


class Refused(ValueError):
    def __init__(self, code: str, reason: str, *, rows: list[dict[str, Any]] | None = None):
        super().__init__(code)
        self.code, self.reason, self.rows = code, reason, rows or []


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def check(schema: str, value: Any) -> None:
    if not _validator("home-leases-v1/" + schema + ".schema.json").is_valid(value):
        raise Refused("environment_lease_unreadable", "invalid_record")


def _base(root: Path) -> Path:
    return root / "state" / "home-leases" / "v1"


def read(root: Path) -> dict[str, dict[str, Any]]:
    from .agent_env import _directory, _bytes
    base = _base(root)
    try:
        _directory(root, base)
        raw = _bytes(base / "ledger.json")
        if raw is None:
            if base.exists():
                raise Refused("environment_lease_unreadable", "ledger_missing")
            return {}
        data = protocol_json.loads(raw)
        if set(data) != {"version", "leases"} or type(data["version"]) is not int or data["version"] != 1 or not isinstance(data["leases"], list):
            raise Refused("environment_lease_unreadable", "invalid_record")
        result = {}
        _directory(root, base / "bindings")
        _directory(root, base / "events")
        ids = set()
        for row in data["leases"]:
            check("record", row)
            ident = row["lease_id"]
            ref = row["holder"]["request_id"]
            if ref in result or ident in ids or not re.fullmatch(r"h-[0-9a-f]{32}", ident):
                raise Refused("environment_lease_unreadable", "invalid_record")
            ids.add(ident)
            binding = protocol_json.loads(_bytes(base / "bindings" / (ident + ".json")) or b"")
            check("record", binding)
            if binding["phase"] != "prepared" or any(row[k] != binding[k] for k in (
                "lease_id", "acquired_at", "manager_root_id", "home_id", "lock_sha256", "environment", "profile")):
                raise Refused("environment_lease_unreadable", "invalid_record")
            if row["phase"] not in {"prepared", "broken"} or row["holder"] != binding["holder"]:
                raise Refused("environment_lease_unreadable", "invalid_record")
            if row["phase"] == "prepared" and row != binding:
                raise Refused("environment_lease_unreadable", "invalid_record")
            if row["phase"] in TERMINAL:
                event = protocol_json.loads(_bytes(base / "events" / (ident + ".json")) or b"")
                check("event", event)
                if event["lease_id"] != ident or event["new_revision"] != row["revision"] or event["previous"] != binding or event["operation"] != "break":
                    raise Refused("environment_lease_unreadable", "invalid_record")
            result[ref] = row
        expected = {r["lease_id"] + ".json" for r in result.values()}
        if set(p.name for p in (base / "bindings").iterdir()) != expected:
            raise Refused("environment_lease_unreadable", "invalid_record")
        events = base / "events"
        terminal = {r["lease_id"] + ".json" for r in result.values() if r["phase"] in TERMINAL}
        if (set(p.name for p in events.iterdir()) if events.exists() else set()) != terminal:
            raise Refused("environment_lease_unreadable", "invalid_record")
        return result
    except Refused:
        raise
    except (ValueError, OSError, TypeError, KeyError) as exc:
        raise Refused("environment_lease_unreadable", "state_unreadable") from exc


def blocks(root: Path, env: str, profile: str) -> None:
    rows = [r for r in read(root).values() if r["phase"] not in TERMINAL and
            r["profile"] == profile and r["environment"] == env]
    if rows:
        raise Refused("environment_home_leased", "blocking_holders", rows=rows)


def _identity(path: Path) -> str:
    info = path.stat()
    return hashlib.sha256(f"{path.resolve()}:{info.st_dev}:{info.st_ino}".encode()).hexdigest()


def _request_holder(args: argparse.Namespace) -> dict[str, Any]:
    for field in ("lease", "request_id", "profile"):
        arg = getattr(args, field, None)
        if arg is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", arg):
            raise Refused("usage", "invalid_selector")
    if getattr(args, "if_revision", 1) < 1:
        raise Refused("usage", "revision_required")
    if args.lease_action not in {"acquire", "bind"}:
        return {}
    try:
        holder: dict[str, Any] = protocol_json.loads(args.holder)
        check("holder", holder)
    except (TypeError, ValueError):
        raise Refused("usage", "invalid_holder") from None
    if args.lease_action == "bind" and holder["kind"] != "bound":
        raise Refused("usage", "invalid_holder")
    if args.lease_action == "acquire" and (
        holder["kind"] != "prepared" or args.request_id != holder["request_id"]
        or not re.fullmatch(r"[0-9a-f]{64}", args.lock_sha256)
    ):
        raise Refused("usage", "invalid_holder")
    return holder


def _operation(args: argparse.Namespace, root: Path, lock: ManagerHomeLock, holder: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    from .agent_env import Payload, _publish, managed_home, resolve_environment
    from .agent_env_adapters import wire

    TransactionEngine(root).require_recovered(lock)
    records = read(root)
    op = args.lease_action
    if op == "list":
        rows = [r for r in records.values() if args.env in (None, r["environment"]) and args.profile in (None, r["profile"])]
        return "listed", {"leases": sorted(rows, key=lambda r: r["lease_id"])}
    base = _base(root)
    if op == "acquire":
        if args.env not in {"claude_code", "codex_cli", "muse"}:
            raise Refused("environment_unknown", "environment_absent")
        row = records.get(args.request_id)
        if row:
            if (holder, args.env, args.profile, args.lock_sha256) != (
                    row["holder"], row["environment"], row["profile"], row["lock_sha256"]):
                raise Refused("environment_lease_holder_mismatch", "request_conflict")
            reason = "already_" + row["phase"] if row["phase"] in TERMINAL else "acquired"
            return reason, {"lease": row, "changed": False}
        try:
            fragment = resolve_environment(root, args.env, args.profile, locked=lock)
        except ValueError as exc:
            if str(exc) == "profile_unknown":
                raise Refused("profile_unknown", "profile_absent") from exc
            raise Refused("environment_home_stale", "home_not_current") from exc
        if fragment["profile"]["lock_sha256"] != args.lock_sha256:
            raise Refused("environment_lease_lock_mismatch", "profile_lock_changed")
        home = managed_home(root, args.env, args.profile)
        # External reservations cannot join a live local native/GUI writer.
        from .agent_env import _lease_fd
        with _lease_fd(root, args.env, args.profile, create=False, external_guard=False):
            pass
        ident = "h-" + uuid.uuid4().hex
        previous = {"kind": "home-lease/1", "lease_id": ident, "manager_root_id": _identity(root),
                    "home_id": _identity(home), "environment": args.env, "profile": args.profile,
                    "lock_sha256": args.lock_sha256, "revision": 1, "phase": "prepared", "acquired_at": stamp(),
                    "holder": holder, "observation": {"state": "not_observed", "observed_at": None}}
        check("record", previous)
        row = previous
        reason = "acquired"
        changes: dict[Path, Payload] = {base / "bindings" / (ident + ".json"): wire(row)}
    else:
        row = next((r for r in records.values() if r["lease_id"] == args.lease), None)
        if not row:
            if op == "release":
                return "unknown_lease", {"lease": None, "changed": False}
            raise Refused("environment_lease_unknown", "unknown_lease")
        phase = row["phase"]
        if phase in TERMINAL and (op == "release" or (op == "break" and phase == "broken")):
            return "already_" + phase, {"changed": False, "lease": row}
        if op == "release":
            raise Refused("environment_lease_release_unconfirmed", "session_state_unknown")
        if args.if_revision != row["revision"]:
            raise Refused("environment_lease_revision_conflict", "revision_changed")
        if op == "bind":
            # The frozen remote manager observation is not interchangeable with a caller's PID.
            raise Refused("environment_lease_authority_refused", "authority_unavailable")
        if not args.operator:
            raise Refused("usage", "operator_confirmation_required")
        if not args.reason or not args.reason.strip() or not re.fullmatch(r"[^\x00-\x1f\x7f]{1,1024}", args.reason):
            raise Refused("usage", "reason_required")
        ident = row["lease_id"]
        now = stamp()
        event = {"kind": "home-lease-event/1", "event_id": "e-" + uuid.uuid4().hex, "operation": "break",
                 "lease_id": ident, "previous": row, "new_revision": row["revision"] + 1,
                 "reason": args.reason, "recorded_at": now}
        check("event", event)
        changes = {base / "events" / (ident + ".json"): wire(event)}
        row = {**row, "phase": "broken", "revision": event["new_revision"],
               "observation": {"state": "operator_break", "observed_at": now}}
        reason = "broken"
    records[row["holder"]["request_id"]] = row
    changes[base / "ledger.json"] = wire({"version": 1, "leases": list(records.values())})
    _publish(root, lock, changes)
    return reason, {"changed": True, "lease": row}


def command(args: argparse.Namespace) -> int:
    response: dict[str, Any] = {"schema_version": 1, "operation": args.lease_action}
    try:
        holder = _request_holder(args)
        if os.name != "posix":
            raise Refused("environment_lease_authority_refused", "authority_unavailable")
        root = config.config_path().parent
        with ManagerHomeLock(root) as lock:
            reason, result = _operation(args, root, lock, holder)
        response.update(ok=True, exit=0, code=None, reason=reason, result=result, details=None)
    except (Refused, ValueError, LockError, OSError) as exc:
        error = exc if isinstance(exc, Refused) else Refused("environment_lease_authority_refused", "authority_unavailable")
        response.update(ok=False, exit=2 if error.code == "usage" else 1, code=error.code, reason=error.reason,
                        result=None, details={"lease_id": None, "revision": None, "holders": error.rows, "count": len(error.rows)})
    check("result", response)
    print(json.dumps(response))
    return int(response["exit"])


def register_lease(actions: Any) -> None:
    lease = actions.add_parser("lease", help="Inspect and manage durable external home reservations")
    subs = lease.add_subparsers(dest="lease_action", required=True)
    for name in ("acquire", "bind", "release", "break", "list"):
        parser = subs.add_parser(name)
        parser.add_argument("--format", choices=["json"], default="json")
        if name in ("list", "acquire"):
            parser.add_argument("--env", required=name == "acquire")
            parser.add_argument("--profile", required=name == "acquire")
        if name == "acquire":
            parser.add_argument("--lock-sha256", required=True)
            parser.add_argument("--request-id", required=True)
        if name in ("acquire", "bind"):
            parser.add_argument("--holder", required=True)
        if name in ("bind", "release", "break"):
            parser.add_argument("--lease", required=True)
        if name in ("break", "bind"):
            parser.add_argument("--if-revision", type=int, required=True)
        if name == "break":
            parser.add_argument("--operator", action="store_true")
            parser.add_argument("--reason")
        parser.set_defaults(agent_handler=command)


def usage(argv: list[str]) -> None:
    op = argv[2]
    reason = "invalid_flags"
    if "--format" in argv:
        idx = argv.index("--format")
        if argv[idx+1:idx+2] != ["json"]:
            reason = "invalid_format"
    if op in ("bind", "break") and "--if-revision" not in argv:
        reason = "revision_required"
    print(json.dumps({"schema_version": 1, "operation": op, "ok": False, "exit": 2, "code": "usage",
                      "reason": reason, "result": None, "details": {"lease_id": None, "revision": None,
                      "holders": [], "count": 0}}))
