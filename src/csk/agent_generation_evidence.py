"""Inspect the published N-only generation corpus independently of manager and vendor state."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
from typing import Any
import zipfile

from . import protocol_json
from .agent_env_validation import _validator
from .identifiers import is_valid_portable_path

FAMILY = "conformance/profile-generations-v1/"
BASELINE = "ab6b1b0960473b359c84d96e7c7749b9be6011e0"
PINS = {
    "a1.json":"9d60e25184f6be15e2f254aa0649eed6f8f95348d5a0aaa0713fe2925595467b",
    "a1.schema.json":"5bd61036499a3bfd5a01f368fe1b300b92b6b2d65ac86b883fb4e1dc21f50217",
    "pairs.json":"8b66a5efd32a55b1ce8be37e8085fb448361b5c47084f57bd19611259d2afa61",
    "pairs.schema.json":"ab2708b4006ef418106b7a1207ced63b11918a3561466b1e84b03f9a98103f57",
    "reuse.json":"5bac594652bccd869a50269f8cc702724b03845bf83854b205409dbf5c238b33",
    "reuse.schema.json":"b3bbd04188a746b670a06c8ed5b8a3c2225bb32cbf32d1b0274939969f7d084c",
}


def require(condition: object, code: str) -> None:
    if not condition:
        raise ValueError(code)


@dataclass(frozen=True)
class Replay:
    revision: int
    phase: str
    starts: int
    binds: int
    operation: str | None = None
    payload: str | None = None
    original_revision: int | None = None


def simulate_bind(state: Replay, operation: str, payload: str, original_revision: int,
                  *, authority: bool = True, matching_registration: bool = True) -> tuple[str,Replay]:
    if not authority:
        return "authority_unavailable",state
    if not matching_registration:
        return "registration_mismatch",state
    if state.phase in ("released","broken"):
        return "terminal_nonadmitting",state
    if state.operation == operation:
        if (state.payload,state.original_revision)!=(payload,original_revision):
            return "request_conflict",state
        return "retrieved",state
    if state.revision != original_revision:
        return "revision_conflict",state
    require(state.phase=="prepared","generation_replay_invalid")
    return "committed", Replay(state.revision+1,"active",state.starts,state.binds+1,operation,payload,original_revision)


def check_a1() -> None:
    prepared=Replay(7,"prepared",1,0)
    verdict,committed=simulate_bind(prepared,"bind","P",7)
    require((verdict,committed.phase,committed.revision,committed.starts,committed.binds)==("committed","active",8,1,1),
            "generation_replay_initial_effect")
    def expect(state: Replay, observed: tuple[str,Replay], code: str) -> None:
        require(observed[0]==code,"generation_replay_disposition")
        require(observed[1]==state,"generation_replay_duplicate_effect")
    expect(committed,simulate_bind(committed,"bind","P",7),"retrieved")
    expect(committed,simulate_bind(committed,"bind","Q",7),"request_conflict")
    expect(committed,simulate_bind(committed,"bind","P",8),"request_conflict")
    expect(committed,simulate_bind(committed,"new","P",7),"revision_conflict")
    expect(committed,simulate_bind(committed,"bind","P",7,authority=False),"authority_unavailable")
    expect(committed,simulate_bind(committed,"bind","P",7,matching_registration=False),"registration_mismatch")
    for phase in ("released","broken"):
        terminal=replace(committed,revision=9,phase=phase)
        expect(terminal,simulate_bind(terminal,"bind","P",7),"terminal_nonadmitting")


def inspect(args: argparse.Namespace) -> int:
    path = args.archive or Path(__file__).with_name("agent_schemas")/"profile-generations.zip"
    raw: dict[str,bytes] = {}
    try:
        with zipfile.ZipFile(path) as z:
            entries=z.infolist()
            require(len(entries)==102 and sum(i.file_size for i in entries)<=2*1024**2,"generation_corpus_inventory")
            for info in entries:
                require(is_valid_portable_path(info.filename) and not info.is_dir() and info.filename not in raw and
                        info.file_size<=1024**2,"generation_corpus_inventory")
                raw[info.filename]=z.read(info)
        docs={}
        schemas={}
        for name in ("pairs","a1","reuse"):
            key=name+".schema.json"
            schema_bytes=raw[FAMILY+key]
            require(hashlib.sha256(schema_bytes).hexdigest()==PINS[key],"generation_schema_digest")
            schemas[name]=protocol_json.loads_canonical(schema_bytes)
            # All three meta-schemas reference only their own local definitions.
            validator=type(_validator("v1/context-lock-v2.schema.json"))(schemas[name])
            docs[name]=protocol_json.loads_canonical(raw[FAMILY+name+".json"])
            require(validator.is_valid(docs[name]),"generation_corpus_shape")
        reuse=docs["reuse"]
        pairs=docs["pairs"]
        a1=docs["a1"]
        require(pairs["baseline_oid"]==reuse["baseline_oid"]==BASELINE,"generation_baseline_mismatch")
        files={r["path"]:r for r in reuse["input_files"]}
        require(len(files)==len(reuse["input_files"])==96 and set(raw)==set(files)|{FAMILY+k for k in PINS},
                "generation_corpus_inventory")
        for name, row in files.items():
            content=raw[name]
            require(hashlib.sha256(content).hexdigest()==row["sha256"] and
                    hashlib.sha1(b"blob "+str(len(content)).encode()+b"\0"+content).hexdigest()==row["git_blob"],
                    "generation_reuse_digest")
        meta={m["clause_id"] for m in pairs["meta_clauses"]}
        mapped: set[str]=set()
        rows={p["id"]:p for p in pairs["pairs"]}
        for row in rows.values():
            clauses=set(row["clause_refs"])
            require(set(row["pending_gates"])=={c for c in clauses if c.startswith("PG-P-")} and
                    set(row["input_files"])<=raw.keys(),"generation_pair_correspondence")
            mapped.update(clauses)
        vocabulary=set(schemas["pairs"]["$defs"]["pair"]["properties"]["clause_refs"]["items"]["enum"])
        require(mapped|meta==vocabulary and not mapped.intersection(meta),"generation_pair_correspondence")
        parent=rows[a1["parent_pair"]]
        require(a1["parent_pair"]=="Q4-V12" and FAMILY+"a1.json" in parent["input_files"]
                and {"PG-HOLDER-01","PG-REPLAY-01","PG-REPLAY-02","PG-P-071"}<=set(parent["clause_refs"]),
                "generation_a1_parent")
        for name in docs:
            key=name+".json"
            require(hashlib.sha256(raw[FAMILY+key]).hexdigest()==PINS[key],"generation_publication_digest")
        check_a1()
        result={"family":"profile-generations-v1","revision":"015993db5b8172b3439ba0b1757a041c0057d6f4",
                "baseline_oid":BASELINE,"pair_rows_verified":len(rows),"meta_clauses":len(meta),
                "baseline_blobs_verified":len(files),"a1_trace_steps":len(a1["steps"]),
                "a1_model_checks":"passed","native_execution":"not-run","conformance_qualified":False,
                "launch_authorized":False}
        if args.pair:
            require(args.pair in rows,"generation_pair_unknown")
            result["pair"]=rows[args.pair]
            if args.pair==a1["parent_pair"]:
                result["a1"]=a1
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,KeyError,TypeError,zipfile.BadZipFile,RuntimeError) as exc:
        raise ValueError("generation_corpus_unreadable") from exc
