"""Resolve and verify effective-posture/1 records independently of provider start."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from . import protocol_json
from .agent_env_adapters import write_wire_json
from .agent_env_validation import _validator

Record = dict[str, Any]
SCHEMA = "effective-posture-v1/record.schema.json"
LIMIT = 64 * 1024


def need(condition: object, code: str) -> None:
    if not condition:
        raise ValueError(code)


def digest(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(protocol_json.canonical_bytes(obj)).hexdigest()


def depth(obj: Any, level: int = 0) -> None:
    need(level <= 12, "posture_invalid")
    if isinstance(obj, (dict, list)):
        for value in (obj.values() if isinstance(obj, dict) else obj):
            depth(value, level + 1)


def decode(raw: bytes) -> Record:
    try:
        need(len(raw) <= LIMIT, "posture_invalid")
        record = protocol_json.loads_canonical(raw)
        depth(record)
        need(protocol_json.canonical_bytes(record) == raw and _validator(SCHEMA).is_valid(record), "posture_invalid")
        return dict(record)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("posture_invalid") from exc


def read_posture(path: Path) -> Record:
    try:
        return decode(protocol_json.read_bytes(path, maximum=LIMIT, follow_symlinks=False))
    except FileNotFoundError as exc:
        raise ValueError("posture_missing") from exc
    except OSError as exc:
        raise ValueError("posture_invalid") from exc


def read_evidence(path: Path) -> Record:
    try:
        obj = protocol_json.loads_canonical(protocol_json.read_bytes(path, maximum=1024 * 1024, follow_symlinks=False))
        need(isinstance(obj, dict), "posture_evidence_invalid")
        return dict(obj)
    except (OSError, ValueError) as exc:
        raise ValueError("posture_evidence_invalid") from exc


def mode(requested: Record) -> str:
    return "strict" if requested["strict"] else "native-project" if requested["native_project"] else "none"


def lease_ref(lease: Record) -> Record:
    return {"record": lease["kind"], "record_sha256": digest(lease),
            **{k: lease[k] for k in ("lease_id", "revision", "manager_root_id", "home_id")},
            **{k: lease["holder"][k] for k in ("request_id", "manager_id", "manager_registered_at")}}


def resolve(evidence: Record, suffix: list[str], *, route: str) -> Record:
    """Project an offline record. Its caller's evidence is never launch authority."""
    state = evidence["launcher_state"]
    lease = evidence["home_lease"]
    qual = evidence["qualification"]
    requested = evidence["resolved_project"]["requested"]
    record = {
        "record": "effective-posture/1", "binding": evidence["current_binding"],
        "permission": evidence["resolved_permission"], "provider": evidence["provider"],
        "project": {"requested": requested, "mode": mode(requested), "no_tools": requested["no_tools"]},
        "native_policy": evidence["native_policy"], "native_suffix": {"argv": suffix, "sha256": digest(suffix)},
        "qualification": {"id": qual["id"], "state": qual["state"], "sha256": digest(qual)},
        "provenance": {"launch_id": state["launch_id"], "route": route,
            "launcher_state": {"record": state["record"], "sha256": digest(state)},
            "home_lease": lease_ref(lease) if lease is not None else None}}
    return decode(protocol_json.canonical_bytes(record))


def relations(record: Record, observed: Record) -> None:
    project = record["project"]
    intent = project["requested"]
    selected = mode(intent)
    permission = record["permission"]
    native = permission["mode"] == "native"
    need(project["mode"] == selected and project["no_tools"] == intent["no_tools"]
         and observed["resolved_project"] == project and observed["resolved_permission"] == permission, "posture_downgrade")
    need(not native or permission["source"] != "default", "posture_default_conflict")
    need(native or selected == "none", "posture_isolation_bypass")
    binding = record["binding"]
    need(binding == observed["current_binding"], "posture_binding_stale")
    suffix = record["native_suffix"]
    need(digest(suffix["argv"]) == suffix["sha256"], "posture_suffix_changed")
    policy = record["native_policy"]
    need(policy == observed["native_policy"], "posture_policy_changed")
    qual = observed["qualification"]
    need(isinstance(qual, dict) and all(isinstance(qual.get(k), str) and qual[k] for k in (
        "inspector_id", "suffix_grammar_id", "id", "state")), "posture_evidence_invalid")
    need(isinstance(qual.get("project_modes"), list) and type(qual.get("no_tools")) is bool
         and isinstance(qual.get("policy_free_suffixes"), list)
         and all(isinstance(x, list) and all(isinstance(a, str) for a in x) for x in qual["policy_free_suffixes"]),
         "posture_evidence_invalid")
    ref = record["qualification"]
    need(ref["state"] == "qualified" and qual["state"] == "qualified", "posture_unqualified")
    need(ref["id"] == qual["id"] and ref["sha256"] == digest(qual)
         and record["provider"] == qual["provider"] == observed["provider"], "posture_qualification_mismatch")
    need(selected in qual["project_modes"], "posture_strict_unsupported" if selected == "strict" else "posture_mode_unsupported")
    need(not intent["no_tools"] or qual["no_tools"] is True, "posture_no_tools_unsupported")
    complete = policy["inspection"] == "complete"
    need(policy["inspection"] != "unsupported" and (not complete or not policy["uninspected_sources"])
         and (not native or complete), "posture_policy_uninspected")
    need(not native or not policy["relaxations"], "posture_policy_relaxed")
    lane = observed["lane"]
    need(lane["approved"] is True and lane["permissions"] == permission["mode"], "posture_lane_unapproved")
    need(suffix["argv"] in qual["policy_free_suffixes"], "posture_suffix_conflict")
    prov = record["provenance"]
    state = observed["launcher_state"]
    need(prov["launch_id"] == state["launch_id"] and state["binding"] == binding
         and prov["launcher_state"] == {"record": state["record"], "sha256": digest(state)}, "posture_provenance_mismatch")
    lease = observed["home_lease"]
    if prov["route"] == "native":
        need(lease is None and prov["home_lease"] is None, "posture_provenance_mismatch")
    else:
        need(lease is not None and lease["phase"] == "prepared"
             and lease["holder"]["kind"] == "prepared", "posture_lease_unavailable")
        need(_validator("home-leases-v1/record.schema.json").is_valid(lease), "posture_provenance_mismatch")
        need(lease_ref(lease) == prov["home_lease"] and lease["profile"] == binding["profile"]
             and "sha256:" + lease["lock_sha256"] == binding["lock_sha256"]
             and lease["environment"] == record["provider"]["environment"], "posture_provenance_mismatch")


def action(args: argparse.Namespace) -> int:
    evidence = read_evidence(args.evidence)
    try:
        if args.posture_command == "resolve":
            suffix = protocol_json.loads_canonical(args.suffix_json)
            need(isinstance(suffix, list), "posture_invalid")
            record = resolve(evidence, suffix, route=args.route)
            relations(record, evidence)
            write_wire_json(protocol_json.canonical_bytes(record))
        else:
            record = read_posture(args.record)
            if args.sha256:
                need(args.sha256 == digest(record), "posture_digest_mismatch")
            relations(record, evidence)
            print(json.dumps({"posture_sha256": digest(record), "relations_verified": True, "launch_admitted": False}))
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("posture_evidence_invalid") from exc
    return 0


def register_posture(actions: Any) -> None:
    parser = actions.add_parser("posture", help="Resolve or audit an unattended launch posture")
    operations = parser.add_subparsers(dest="posture_command", required=True)
    verify = operations.add_parser("verify")
    verify.add_argument("record", type=Path)
    verify.add_argument("--evidence", required=True, type=Path)
    verify.add_argument("--sha256")
    build = operations.add_parser("resolve")
    build.add_argument("--evidence", required=True, type=Path)
    build.add_argument("--route", choices=["hosted", "native"], required=True)
    build.add_argument("--suffix-json", default="[]", help="Exact ordered native argument array")
    parser.set_defaults(agent_handler=action)


def register_launch(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--effective-posture", type=Path, help="Require the effective-posture/1 launch route")
    for selector in ("strict", "native-project", "no-tools"):
        parser.add_argument("--" + selector, action="store_true")


def admit_requested(args: argparse.Namespace) -> None:
    path = getattr(args, "effective_posture", None)
    requested = {k: bool(getattr(args, k, False)) for k in ("strict", "native_project", "no_tools")}
    if not path and not any(requested.values()):
        return
    if path is None:
        raise ValueError("posture_missing")
    record = read_posture(path)
    need(record["provider"]["environment"] == args.env_id, "posture_qualification_mismatch")
    need(record["native_suffix"] == {"argv": args.native_args, "sha256": digest(args.native_args)}, "posture_suffix_changed")
    if any(requested.values()):
        need(record["project"]["requested"] == requested, "posture_downgrade")
    # EPA-C1 currently has neither a qualified protected execution authority nor
    # an adopted receiver. Offline evidence or the carrier's label cannot supply one.
    raise ValueError("posture_unqualified")
