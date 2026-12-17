"""Command-line entry points for single-account agent stations."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import select
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from . import config, protocol_json
from .station_control import module_argv, read_frame, request
from .station_mail import mcp
from .station_store import (Record, StationError, archive, create, database, exclusive, load, require, root,
                            snapshot, state, station_dir)


def register_station(subparsers: Any) -> None:
    s = subparsers.add_parser("station", help="Manage local agent stations")
    actions = s.add_subparsers(dest="station_command", required=True)
    actions.add_parser("list")
    add = actions.add_parser("create")
    add.add_argument("id")
    add.add_argument("--project", required=True, type=Path)
    add.add_argument("--profile", required=True)
    add.add_argument("--agent", required=True)
    add.add_argument("--model")
    add.add_argument("--effort")
    add.add_argument("--kind", choices=["cli", "gui"], default="cli")
    add.add_argument("--context-mode", choices=["continue", "fresh"], default="continue")
    add.add_argument("--runtime")
    add.add_argument("--mail", default="file-queue", help="file-queue, a2a, mcp, none, or external:/absolute/plugin")
    add.add_argument("--mail-backend", choices=("file-queue", "a2a"), help="Storage/transport for the MCP mailbox")
    add.add_argument("--address")
    add.add_argument("--allow-sender", action="append", default=[])
    add.add_argument("--deny-tool", action="append", default=[])
    add.add_argument("--deny-mcp", action="append", default=[])
    add.add_argument("--allow-busy", choices=["steer","interrupt"], action="append", default=[])
    add.add_argument("--paused", action="store_true")
    add.add_argument("--max-per-hour", type=int, default=20)
    add.add_argument("--min-interval", type=float, default=15)
    add.add_argument("--debounce", type=float, default=3)
    add.add_argument("--poll-interval", type=float, default=5)
    for action in ("up", "down", "rm", "wake", "status", "pause", "resume-mail", "attach", "deliver", "reconcile"):
        sub = actions.add_parser(action)
        sub.add_argument("id")
        if action == "attach":
            sub.add_argument("--once", action="store_true", help="Read one batch of hosted protocol observations")
        if action == "reconcile":
            sub.add_argument("--item")
            sub.add_argument("--if-attempt",type=int)
            sub.add_argument("--outcome",choices=["applied","retry"])
            sub.add_argument("--evidence", help="Reference to operator-checked external evidence")
            sub.add_argument("--checked-effects",action="store_true",
                             help="Confirm that side effects were checked before requesting a retry")
        if action == "wake":
            sub.add_argument("--reason", default="operator")
        if action == "deliver":
            sub.add_argument("--mode", choices=["next_turn", "steer", "interrupt"], default="next_turn")
            sub.add_argument("--request-id")
            sub.add_argument("--native-session", metavar="SESSION")
            sub.add_argument("text")
    s.set_defaults(agent_handler=handle)
    p = subparsers.add_parser("mail-mcp", help="Serve the station mailbox over MCP stdio")
    p.add_argument("--station", dest="id", required=True)
    p.set_defaults(agent_handler=handle, station_command="mail-mcp")


def record_for(args: argparse.Namespace) -> Record:
    record = {"schema_version": 1, "id": args.id, "project": str(args.project.resolve(strict=True)),
            "profile": args.profile, "kind": args.kind, "context_mode": args.context_mode,
            "agent": {"env_id": args.agent, "model": args.model, "effort": args.effort},
            "runtime": args.runtime or ("gui" if args.kind == "gui" else "headless-resume"),
            "mail": {"plugin": args.mail, "address": args.address or args.id}, "authorized_senders": args.allow_sender,
            "wake": {"paused": args.paused, "min_interval": args.min_interval,
                     "max_per_hour": args.max_per_hour, "poll_interval": args.poll_interval, "debounce": args.debounce}}
    if args.mail == "mcp":
        record["mail"]["backend"] = getattr(args, "mail_backend", None) or "file-queue"
    elif getattr(args, "mail_backend", None):
        raise StationError("station_mail_invalid")
    tools, servers = getattr(args, "deny_tool", []), getattr(args, "deny_mcp", [])
    if tools or servers:
        require(args.kind == "gui", "station_kind_runtime_mismatch")
        record["gui_surface"] = {"tools": tools, "servers": servers}
    if getattr(args, "allow_busy", []):
        record["busy_modes"] = sorted(set(args.allow_busy))
    return record


def up(path: Path) -> Record:
    read, write = os.pipe()
    try:
        host = subprocess.Popen(module_argv("csk.station_host", str(write)), cwd=path,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True, pass_fds=(write,))
    finally:
        os.close(write)
    with os.fdopen(read, "rb") as stream:
        require(select.select([stream], [], [], 30)[0], "station_start_unknown")
        response = read_frame(stream)
    if response.get("ok") is not True:
        with contextlib.suppress(subprocess.TimeoutExpired):
            host.wait(timeout=2)
        raise StationError(str(response.get("error", "station_start_failed")))
    return {"id": path.name, "pid": host.pid, "started": True}


def down(path: Path) -> Record:
    try:
        request(path, {"op": "stop"})
    except (FileNotFoundError, ConnectionRefusedError):
        pass
    deadline = time.monotonic() + 42
    while time.monotonic() < deadline:
        try:
            with exclusive(path), database(path) as db:
                require(not state(db, "active"), "station_termination_unconfirmed")
                return {"state": "down"}
        except StationError as exc:
            if str(exc) != "station_already_up":
                raise
        time.sleep(.1)
    raise StationError("station_termination_unconfirmed")


def run(home: Path, args: argparse.Namespace) -> Any:
    action = args.station_command
    require(os.name == "posix", "station_named_pipe_unsupported")
    if action == "create":
        return {"id": create(home, record_for(args)).name}
    if action == "list":
        if not os.path.lexists(home / "stations"):
            return []
        return [load(station_dir(home, p.name)) for p in sorted(root(home).iterdir()) if not p.name.startswith(".")]
    path = station_dir(home, args.id)
    load(path)
    if action in ("rm", "down"):
        from .station_hooks import _active
        require(not _active(path), "station_native_session_active")
    if action == "rm":
        return {"archived": archive(home, args.id)}
    if action == "up":
        return up(path)
    if action == "down":
        return down(path)
    if action == "status":
        try:
            return request(path, {"op": "status"})
        except (FileNotFoundError, ConnectionRefusedError):
            from .station_hooks import _active, native_op
            if _active(path):
                return {**snapshot(path), **native_op(path, {"op":"status"})}
            with database(path) as db:
                current = "unknown" if state(db, "active") else "down"
            return {**snapshot(path), "state": current}
    if action == "attach":
        if getattr(args, "once", False):
            return {**request(path, {"op":"observe", "epoch":"", "after":0}), "exit_code":0}
        reply = request(path, {"op": action})
        return {"exit_code": subprocess.call(reply["argv"], cwd=load(path)["project"])}
    payload: Record = {"op": action}
    if action == "reconcile":
        if any(v is not None for v in (args.item,args.if_attempt,args.outcome,args.evidence)) or args.checked_effects:
            payload.update(id=args.item,attempt=args.if_attempt,outcome=args.outcome,evidence=args.evidence,checked=args.checked_effects)
        return request(path,payload)
    if action == "wake":
        payload["reason"] = args.reason
    if action == "deliver":
        if args.native_session:
            from .agent_native import deliver
            return deliver(load(path), path, args.native_session, args.text, args.mode, args.request_id)
        payload.update(text=args.text, mode=args.mode, id=args.request_id or uuid.uuid4().hex)
    try:
        return request(path, payload)
    except (FileNotFoundError, ConnectionRefusedError):
        from .station_hooks import native_op
        return native_op(path, payload)


_CLASSIFIED_STATION_ERROR_PREFIXES = (
    "containment_",
    "destructive_bypass_",
    "gateway_",
    "network_",
    "policy_",
    "gui_",
    "host_",
    "sandbox_",
    "sidecar_",
    "local_model_",
    "model_",
)


def handle(args: argparse.Namespace) -> int:
    home = config.config_path().parent.absolute()
    try:
        if args.station_command == "mail-mcp":
            return mcp(station_dir(home, args.id))
        val = run(home, args)
        print(json.dumps(val, ensure_ascii=True))
        if args.station_command == "attach":
            return int(val["exit_code"])
        return 0
    except (
        OSError,
        ValueError,
        sqlite3.Error,
        subprocess.SubprocessError,
        RuntimeError,
        config.ConfigError,
    ) as exc:
        from . import agent_run
        from .exit_codes import classify_exception, extract_error_code
        from .gateway_connect import ConnectRelayError
        from .gateway_proxy import GatewayProxyError
        from .gateway_sidecar import GatewaySidecarError
        from .sandbox_runtime import SandboxRuntimeError

        if isinstance(
            exc,
            (
                GatewaySidecarError,
                ConnectRelayError,
                GatewayProxyError,
                SandboxRuntimeError,
                agent_run.SandboxPolicyError,
                config.ConfigError,
            ),
        ):
            exit_code, default_code = classify_exception(exc)
            code = extract_error_code(exc) or default_code
            print(json.dumps({"ok": False, "error": code}), file=sys.stderr)
            return exit_code
        if isinstance(exc, StationError):
            raw_code = str(exc)
            extracted = extract_error_code(exc)
            if extracted is not None and extracted.startswith(_CLASSIFIED_STATION_ERROR_PREFIXES):
                exit_code, _ = classify_exception(exc)
                print(json.dumps({"ok": False, "error": raw_code}), file=sys.stderr)
                return exit_code
            print(json.dumps({"ok": False, "error": raw_code}), file=sys.stderr)
            return 1
        print(json.dumps({"ok": False, "error": "station_operation_failed"}), file=sys.stderr)
        return 1
