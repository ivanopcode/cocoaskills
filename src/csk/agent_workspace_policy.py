"""Inspect a proposed policy grant against explicit evidence; no runtime authority is issued."""
from __future__ import annotations

import argparse
from datetime import datetime
from functools import lru_cache
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
from typing import Any

from . import protocol_json
from .agent_env_validation import _validator


def _time(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("workspace_trust_ledger_unreadable")
    return result


def _exact(value: str) -> bool:
    if re.search(r"[\x00-\x1f*?\[\]{}]",value):
        return False
    path = PureWindowsPath(value) if "\\" in value or re.match(r"^[A-Za-z]:",value) else PurePosixPath(value)
    return path.is_absolute() and value != path.anchor and ".." not in path.parts and str(path)==value


def _destination(data: dict[str, Any]) -> str:
    path = data["repository_path"]
    if (not path.startswith("/") or any(part in ("", ".", "..") for part in path[1:].split("/"))
            or any(c.isspace() or ord(c)<32 or c in "%?#\\" for c in path)):
        raise ValueError("workspace_trust_ledger_unreadable")
    ssh = data["transport"] == "ssh"
    user = data["user"]+"@" if ssh else ""
    port = "" if data["port"] == (22 if ssh else 443) else ":"+str(data["port"])
    return f"{data['transport']}://{user}{data['host']}{port}{path}"


@lru_cache
def _schema() -> Any:
    def anchored(node: Any) -> Any:
        if isinstance(node,list):
            return [anchored(item) for item in node]
        if isinstance(node,dict):
            return {k: (v+"(?![\\s\\S])" if k=="pattern" and v.endswith("$") else anchored(v)) for k,v in node.items()}
        return node
    original = _validator("workspace-trust-policy-grant-v1/workspace-trust-policy-grant-v1.schema.json")
    return type(original)(anchored(original.schema),format_checker=original.FORMAT_CHECKER)


def _inspect(record: dict[str, Any], facts: dict[str, Any]) -> str | None:
    code = "workspace_trust_ledger_unreadable"
    if not _schema().is_valid(record):
        return code
    subject, issuer = record["subject"], record["issuer"]
    destination = _destination(subject["canonical_destination"])
    if (not _exact(subject["path"]) or len(subject["path"].encode())>4096 or subject["path"]!=subject["repository"]["root"]
            or subject["repository"]["primary_remote"] != destination):
        return code
    grant = record["surfaces"]
    hooks = grant["hooks"]
    if len({h["hook_id"] for h in hooks})!=len(hooks):
        return code
    chain = [*record["state_history"], record["state"]]
    order = tuple(row["status"] for row in chain)
    times = [_time(row["time"]) for row in chain]
    if (order not in (("active",),("active","revoked"),("active","lapsed"),("active","lapsed","revoked"))
            or times!=sorted(times) or chain[0]["time"]!=record["time"] or chain[0]["by"]!=issuer
            or _time(record["review_by"])<=_time(record["time"])
            or any((row["by"] is None)!=(row["status"]=="lapsed") for row in chain)):
        return code
    if any(facts[k] is not True for k in ("policy_readable","ledger_readable","journal_readable")):
        return code
    if (facts["approval_source"] not in ("operator-command","keeper-command") or facts["authenticated_approval"] is not True
            or facts["approved_issuer"]!=issuer or facts["approval_source"]!=issuer["actor"]["kind"]+"-command"):
        return "workspace_trust_policy_authority"
    policy, registration = facts["policy"],facts["registration"]
    if policy is None or registration is None:
        return "workspace_untrusted"
    if record["policy"]!={"entry_id":policy["entry_id"],"sha256":hashlib.sha256(protocol_json.canonical_bytes(policy)).hexdigest()}:
        return "workspace_trust_policy_digest"
    if order[-1]=="revoked" or record["grant_id"] in facts["revoked_ids"]:
        return "workspace_trust_grant_revoked"
    now = _time(facts["now"])
    if (order[-1]=="lapsed" or record["review_by"]!=policy["review_by"] or now>=_time(record["review_by"])
            or _time(record["time"])<_time(policy["time"]) or times[-1]>now):
        return "workspace_untrusted"
    identity=record["identity"]
    if (subject["checkout_id"]!=registration["checkout_id"] or subject["registration_sha256"]!=registration["sha256"]
            or subject["path"]!=registration["path"] or identity["root_identity"]!=registration["root_identity"]
            or subject["repository"]!=facts["repository"] or facts["nofollow_identity_matches"] is not True
            or subject["repository"]["root_commit"]!=policy["root_commit"]):
        return "workspace_trust_repository_changed"
    if (subject["canonical_destination"]!=policy["canonical_destination"] or
            any(facts[k] is not True for k in ("destination_verified","ssh_pins_match","command_free_routing"))
            or facts["remote_spelling"]!=destination or destination not in policy["remote_spellings"]):
        return "workspace_trust_destination_mismatch"
    if (identity["environment"]!=facts["environment"] or identity["lane_id"]!=facts["lane_id"]
            or identity["environment"] not in policy["environments"] or identity["lane_id"] not in policy["lanes"]
            or policy["issuer"]!=issuer or (grant["project_trust"] and not policy["project_trust"])):
        return "workspace_untrusted"
    if facts["adapter_qualified"] is not True:
        return "workspace_trust_adapter_unqualified"
    if (facts["hook_state_readable"] is not True or any(row not in policy["hooks"] for row in hooks)
            or any(row not in hooks for row in [*facts["effective_hooks"],*facts["native_hook_approvals"]])):
        return "workspace_trust_hook_digest"
    return None


def inspect(args: argparse.Namespace) -> int:
    if args.policy_op == "enroll":
        raise ValueError("workspace_trust_policy_enrollment_stub")
    try:
        rec = protocol_json.loads_canonical(protocol_json.read_bytes(args.record, maximum=1048576, follow_symlinks=False))
        evidence = protocol_json.loads_canonical(protocol_json.read_bytes(args.evidence, maximum=1048576, follow_symlinks=False))
        diagnostic = _inspect(rec,evidence)
    except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError):
        diagnostic = "workspace_trust_ledger_unreadable"
    accepted = diagnostic is None
    print(json.dumps({"launch_authorized":False, "evaluation":{"diagnostic":diagnostic,"admitted":accepted,
        "event":"policy-grant" if accepted else None,"surfaces":rec["surfaces"] if accepted else None}},sort_keys=True))
    return 0 if accepted else 1


def register(ops: Any) -> None:
    group = ops.add_parser("policy", help="Inspect workspace policy-grant evidence")
    actions = group.add_subparsers(dest="policy_op",required=True)
    verify = actions.add_parser("verify")
    verify.add_argument("--record",type=Path,required=True)
    verify.add_argument("--evidence",type=Path,required=True)
    verify.set_defaults(agent_handler=inspect)
    actions.add_parser("enroll").set_defaults(agent_handler=inspect)
