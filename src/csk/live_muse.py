"""Single-writer Muse MSP session on a private, durable stdio host."""
from __future__ import annotations

import re
import secrets
from pathlib import Path
import time
import uuid
from typing import Any, Callable

from .agent_run import launch_plan
from .live_protocol import Wire
from .live_runtime import LiveSession
from .station_control import mail_descriptor
from .station_runtime import resolve_station_project_id, run_station_cleanup
from .station_store import Record, require
import subprocess


def uuid7() -> str:
    timestamp = int(time.time() * 1000) & ((1 << 48) - 1)
    bits = (timestamp << 80) | (7 << 76) | (secrets.randbits(12) << 64) | (2 << 62) | secrets.randbits(62)
    return str(uuid.UUID(int=bits))


class MSP:
    def __init__(self, wire: Wire, record: Record, previous: str | None, mail: Record | None):
        self.wire, self.record = wire, record
        self.session = previous or uuid7()
        require(str(uuid.UUID(self.session)) == self.session, "station_session_mismatch")
        caps = ["sessionMcp"] if mail else []
        hello = self.rpc("initialize", {"clientInfo":{"name":"csk","version":"1"},
            "capabilities":{"userInputDialogs":False,"requestedCapabilities":caps}})
        version = hello.get("serverInfo",{}).get("version")
        schema = hello.get("schema",{})
        require(version in ("1.4.25","1.4.25-R9361.1") and schema.get("version")==1 and
                schema.get("compatibilityEpoch",0)==0 and isinstance(schema.get("fingerprint"),str) and
                re.fullmatch("sha256:[0-9a-f]{64}",schema["fingerprint"]), "station_msp_version_unverified")
        observed_home = Path(str(hello.get("museHome","")))
        require(observed_home.is_absolute() and observed_home.resolve() == observed_home and
                observed_home == Path(record["muse_home"]), "station_msp_home_mismatch")
        require(hello.get("sessionDurability")=="durable" and set(caps).issubset(hello.get("grantedCapabilities",[])),
                "station_msp_capability_unavailable")
        wire.send({"jsonrpc":"2.0","method":"initialized"})
        params: Record = {"commandId":uuid7(),"sessionId":self.session}
        if previous:
            params["excludeItems"]=True
        else:
            params["workspaceRoot"]=record["project"]
        if record["agent"].get("model"):
            params["modelId"]=record["agent"]["model"]
        if mail:
            params["config"]={"mcpServers":{"csk-mail":{"transport":"stdio",**mail}}}
        response=self.rpc("session/resume" if previous else "session/start",params)
        self._identity(response.get("session",{}))
        self.read_idle()

    def _identity(self, row: Record) -> None:
        require(row.get("sessionId")==self.session and row.get("workspaceRoot")==self.record["project"],
                "station_session_mismatch")
        model=self.record["agent"].get("model")
        require(not model or row.get("modelId")==model, "station_msp_model_mismatch")

    def _notice(self, message: Record) -> None:
        require(message.get("jsonrpc")=="2.0" and "id" not in message and isinstance(message.get("method"),str),
                "station_request_unhandled")
        kind=message["method"]
        params=message.get("params",{})
        require(isinstance(params,dict) and params.get("sessionId",self.session)==self.session,
                "station_turn_identity_conflict")
        require(kind not in ("session/closed","turn/started","turn/completed","turn/retracted") and
                not kind.startswith(("approval/","userInput/")), "station_readiness_unknown")
        if kind=="session/statusChanged":
            require(params.get("status") in ("idle","running") and not params.get("attention"), "station_readiness_unknown")

    def rpc(self, method: str, params: Record, observe: Callable[[Record],None] | None=None) -> Record:
        return self.wire.rpc(method,params,acp=True,observe=observe or self._notice)

    def read_idle(self) -> Record:
        result=self.rpc("session/read",{"sessionId":self.session,"excludeItems":True})
        row=result.get("session",{})
        self._identity(row)
        require(row.get("status")=="idle" and "activeTurnId" in row and row["activeTurnId"] is None and
                not row.get("attention") and not row.get("externalWait") and result.get("pendingRequests")==[] and
                result.get("queuedInputs",[])==[], "station_readiness_unknown")
        return result

    def deliver(self,text:str) -> None:
        self.read_idle()
        command=uuid7()
        terminal: list[Record] = []
        def receive(item: Record) -> None:
            method=item.get("method")
            if method in ("turn/started","turn/completed"):
                p=item.get("params",{})
                require(item.get("jsonrpc")=="2.0" and "id" not in item and p.get("sessionId")==self.session and
                        p.get("turnId")==command and bool(p.get("viewCursor")), "station_turn_identity_conflict")
                if method=="turn/started":
                    require(p.get("commandId")==command,"station_turn_identity_conflict")
                else:
                    require(not terminal and p.get("terminal")=="completed" and not p.get("error"),
                            "station_completion_unconfirmed")
                    terminal.append(p)
            else:
                self._notice(item)
        params: Record={"commandId":command,"sessionId":self.session,"ifBusy":"queue","input":[{"type":"text","text":text}]}
        if self.record["agent"].get("effort"):
            params["reasoningEffort"]=self.record["agent"]["effort"]
        result=self.rpc("turn/start",params,receive)
        require(result.get("commandId")==command and result.get("turnId")==command and result.get("status")=="accepted"
                and result.get("disposition")=="started" and result.get("startedNewTurn") is True,
                "station_msp_admission_unconfirmed")
        if not terminal:
            def completed(item:Record) -> bool:
                receive(item)
                return bool(terminal)
            self.wire.until(completed,turn=True)
        last=self.read_idle().get("lastTurn",{})
        require(last.get("turnId")==command and last.get("terminal")=="completed","station_completion_unconfirmed")


class MuseSession(LiveSession):
    def _launch(self, previous:str | None) -> None:
        require(self.record["agent"]["env_id"]=="muse","station_runtime_mismatch")
        selection: Record={}
        self._ensure_gateway_session()
        run_station_cleanup(self._cleanup_callbacks)
        station_project_id = resolve_station_project_id(self.path.parent.parent, self.record)
        from .station_runtime import _load_station_machine_config, _resolve_station_profile_and_slot

        _muse_cfg = _load_station_machine_config(self.path.parent.parent)
        _, resolved_slot_tag = _resolve_station_profile_and_slot(
            self.record,
            machine_cfg=_muse_cfg,
            project_id=station_project_id,
            env_id="muse",
        )
        cmd,env=launch_plan(
            self.path.parent.parent,
            self.fragment,
            managed=True,
            station=True,
            project_id=station_project_id,
            permissions="native",
            native_args=["serve"],
            model=self.record["agent"]["model"],
            effort=self.record["agent"]["effort"],
            protocol_selection=selection,
            gateway_session=self.gateway_session,
            expected_chain_digest=(
                self._expected_chain_digest
                if self._expected_chain_digest is not None
                else (self._gateway_lease.chain_digest_sha256 if self._gateway_lease is not None else None)
            ),
            cleanup_callbacks=self._cleanup_callbacks,
            cwd=Path(self.record["project"]),
            slot_tag=resolved_slot_tag,
        )
        env["MUSE_NO_AUTO_UPDATE"]="1"
        record={**self.record,"agent":{**self.record["agent"],**selection},
                "muse_home":str(Path(self.fragment["env"]["XDG_DATA_HOME"]) / "muse")}
        mail=mail_descriptor(record,self.path) if record["mail"]["plugin"]!="none" else None
        with self.lifecycle:
            require(not self.stopping,"station_stopping")
            self.child=subprocess.Popen(cmd,cwd=record["project"],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL,start_new_session=True,pass_fds=(self.lease_fd,),bufsize=0)
            self.wire=Wire(self.child)
        self.msp=MSP(self.wire,record,previous,mail)
        self.phase="idle"

    def status(self) -> str:
        if self.stopping or self.child is None or self.child.poll() is not None:
            return "down"
        if self.phase=="idle" and self.wire and self.wire.pending():
            try:
                self.msp.read_idle()
            except Exception:
                self.phase="parked"
        return self.phase

    def deliver(self,text:str,mode:str,session:str | None) -> str:
        require(mode=="next_turn" and self.status()=="idle","station_readiness_unknown")
        self.phase="busy"
        try:
            if self.completed and self.record["context_mode"]=="fresh":
                with self.lifecycle:
                    require(not self.stopping and self._close(),"station_termination_unconfirmed")
                self._launch(None)
                self.phase="busy"
            require(session in (None,self.msp.session),"station_resume_unconfirmed")
            self.msp.deliver(text)
            self.completed=True
            self.phase="idle"
            return self.msp.session
        except BaseException:
            self.phase="parked"
            raise
