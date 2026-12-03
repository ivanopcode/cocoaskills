"""Correlated, bounded messages on a station-owned pair of anonymous pipes."""
from __future__ import annotations

import json
import os
import select
import subprocess
import time
from typing import Any, Callable

from . import protocol_json
from .station_store import StationError, require


class Wire:
    def __init__(self, process: subprocess.Popen[bytes]):
        require(os.name == "posix", "station_named_pipe_unsupported")
        assert process.stdin and process.stdout
        self.output = process.stdout.fileno()
        self.input = process.stdin.fileno()
        self.buffer = bytearray()
        self.sequence = 0
        self.timeout = 15.0

    def pending(self) -> bool:
        return bool(self.buffer or select.select([self.output], [], [], 0)[0])

    def send(self, data: dict[str, Any]) -> None:
        raw = json.dumps(data, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        require(len(raw) < 1024 * 1024, "station_frame_too_large")
        view = memoryview(raw)
        os.set_blocking(self.input, False)
        deadline = time.monotonic() + 5
        while view:
            require(select.select([], [self.input], [], max(0, deadline - time.monotonic()))[1], "station_write_unknown")
            count = os.write(self.input, view)
            require(count > 0, "station_write_unknown")
            view = view[count:]

    def receive(self, deadline: float) -> dict[str, Any]:
        while b"\n" not in self.buffer:
            require(len(self.buffer) <= 1024 * 1024 and time.monotonic() < deadline, "station_observation_unknown")
            require(select.select([self.output], [], [], max(0, deadline - time.monotonic()))[0], "station_observation_unknown")
            raw = os.read(self.output, 65536)
            require(raw, "station_stream_closed")
            self.buffer.extend(raw)
        line, _, rest = self.buffer.partition(b"\n")
        self.buffer = bytearray(rest)
        require(len(line) <= 1024 * 1024, "station_frame_too_large")
        item = protocol_json.loads(bytes(line))
        require(isinstance(item, dict), "station_protocol_invalid")
        return dict(item)

    def until(self, accept: Callable[[dict[str, Any]], bool], *, turn: bool = False) -> dict[str, Any]:
        deadline = time.monotonic() + (900 if turn else self.timeout)
        while time.monotonic() < deadline:
            item = self.receive(deadline)
            if accept(item):
                return item
        raise StationError("station_observation_unknown")

    def rpc(self, method: str, params: dict[str, Any], *, acp: bool = False,
            observe: Callable[[dict[str, Any]], None] | None = None, turn: bool = False) -> dict[str, Any]:
        self.sequence += 1
        seq = self.sequence
        self.send({"method": method, "params": params, "id": seq, **({"jsonrpc": "2.0"} if acp else {})})

        def reply(item: dict[str, Any]) -> bool:
            if acp:
                require(item.get("jsonrpc") == "2.0", "station_protocol_invalid")
            if "id" in item:
                require("method" not in item and type(item["id"]) is int and item["id"] == seq
                        and "error" not in item and isinstance(item.get("result"), dict), "station_reply_unconfirmed")
                return True
            require(isinstance(item.get("method"), str), "station_protocol_invalid")
            if observe:
                observe(item)
            return False

        return dict(self.until(reply, turn=turn)["result"])


def _session(value: Any) -> str:
    from .station_store import name
    return name(value)


class Codex:
    busy: Any = None
    args = ["app-server"]

    def __init__(self, wire: Wire, record: dict[str, Any], previous: str | None):
        self.wire = wire
        ready = wire.rpc("initialize", {"clientInfo": {"name": "csk", "title": "CocoaSkills", "version": "1"}})
        require(all(ready.get(k) for k in ("userAgent", "platformFamily", "platformOs")), "station_initialize_unconfirmed")
        wire.send({"method": "initialized", "params": {}})
        params = {"cwd": record["project"]}
        if record["agent"]["model"]:
            params["model"] = record["agent"]["model"]
        if record["agent"].get("provider"):
            params["modelProvider"] = record["agent"]["provider"]
        if previous:
            params["threadId"] = previous
        thread = wire.rpc("thread/resume" if previous else "thread/start", params)["thread"]
        self.session = _session(thread["id"])
        require(thread.get("status", {}).get("type") == "idle", "station_readiness_unknown")
        if previous:
            require(previous == self.session, "station_resume_unconfirmed")
        self.effort = record["agent"]["effort"]

    def deliver(self, text: str) -> None:
        started = None

        def observe(item: dict[str, Any]) -> None:
            nonlocal started
            method = item.get("method")
            params = item.get("params", {})
            require(params.get("threadId", self.session) == self.session, "station_turn_identity_conflict")
            if method == "thread/status/changed":
                require(params.get("status", {}).get("type") in {"active", "idle"}, "station_readiness_unknown")
            if method == "error":
                raise StationError("station_completion_unconfirmed")
            if method in ("turn/started", "turn/completed"):
                p = item["params"]
                require(p["threadId"] == self.session and method == "turn/started"
                        and p["turn"]["status"] == "inProgress", "station_turn_identity_conflict")
                started = _session(p["turn"]["id"])

        params = {"threadId": self.session, "input": [{"type": "text", "text": text}]}
        if self.effort:
            params["effort"] = self.effort
        receipt = self.wire.rpc("turn/start", params, observe=observe)["turn"]
        turn = _session(receipt["id"])
        require(receipt["status"] == "inProgress" and started in (None, turn), "station_turn_identity_conflict")

        if self.busy:
            from .station_busy import codex
            def progress(item: dict[str, Any]) -> None:
                observe(item)
                require(started in (None, turn), "station_turn_identity_conflict")
            codex(self.wire, self.busy, self.session, turn, progress)
            return

        def completed(item: dict[str, Any]) -> bool:
            require("id" not in item and isinstance(item.get("method"), str), "station_request_unhandled")
            if item["method"] != "turn/completed":
                observe(item)
                require(started in (None, turn), "station_turn_identity_conflict")
                return False
            p = item["params"]
            require(p["threadId"] == self.session and p["turn"]["id"] == turn, "station_turn_identity_conflict")
            require(p["turn"]["status"] == "completed" and not p["turn"].get("error"), "station_completion_unconfirmed")
            return True
        self.wire.until(completed, turn=True)


class Claude:
    args = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]

    def __init__(self, wire: Wire, record: dict[str, Any], previous: str):
        self.wire = wire
        self.session = previous
        wire.send({"type": "control_request", "request_id": "csk-init", "request": {"subtype": "initialize"}})
        def ready(item: dict[str, Any]) -> bool:
            if item.get("type") == "system":
                return False
            response = item.get("response", {})
            require(item.get("type") == "control_response" and response.get("request_id") == "csk-init" and
                    response.get("subtype") == "success", "station_initialize_unconfirmed")
            return True
        wire.until(ready)

    def deliver(self, text: str) -> None:
        self.wire.send({"type": "user", "message": {"role": "user", "content": text},
                        "parent_tool_use_id": None, "session_id": self.session})
        def completed(item: dict[str, Any]) -> bool:
            require(item.get("type") in {"user", "assistant", "system", "stream_event", "rate_limit_event", "result"},
                    "station_request_unhandled")
            if item.get("session_id") is not None:
                require(item["session_id"] == self.session, "station_turn_identity_conflict")
            if item["type"] != "result":
                return False
            require(item.get("session_id") == self.session and item.get("subtype") == "success"
                    and item.get("is_error") is False, "station_completion_unconfirmed")
            return True
        self.wire.until(completed, turn=True)


class Pi:
    busy: Any = None
    args = ["--mode", "rpc"]

    def __init__(self, wire: Wire, record: dict[str, Any], previous: str | None):
        self.wire = wire
        state = self.check_idle()
        self.session = _session(state["sessionId"])
        require(not previous or self.session == previous, "station_resume_unconfirmed")

    def command(self, command: str, **params: str) -> dict[str, Any]:
        self.wire.sequence += 1
        ident = str(self.wire.sequence)
        self.wire.send({"id": ident, "type": command, **params})
        def reply(item: dict[str, Any]) -> bool:
            if command == "prompt" and item.get("type") == "agent_start":
                self.agent_started = True
            if item.get("type") != "response":
                require(item.get("type") in {"agent_start", "turn_start", "message_start", "message_update"}, "station_reply_unconfirmed")
                return False
            require(item.get("id") == ident and item.get("command") == command and item.get("success") is True,
                    "station_reply_unconfirmed")
            return True
        data = self.wire.until(reply).get("data", {})
        require(isinstance(data, dict), "station_reply_unconfirmed")
        return dict(data)

    def check_idle(self) -> dict[str, Any]:
        state = self.command("get_state")
        require(state.get("isStreaming") is False and state.get("isCompacting") is False
                and state.get("pendingMessageCount") == 0, "station_readiness_unknown")
        return state

    def deliver(self, text: str) -> None:
        require(self.check_idle()["sessionId"] == self.session, "station_resume_unconfirmed")
        self.agent_started = False
        self.command("prompt", message=text)
        if self.busy:
            from .station_busy import pi
            pi(self, self.busy, self.agent_started)
            return
        def settled(item: dict[str, Any]) -> bool:
            require(isinstance(item.get("type"), str) and item["type"] not in {"extension_error", "response", "extension_ui_request"},
                    "station_request_unhandled")
            return bool(item["type"] == "agent_settled")
        self.wire.until(settled, turn=True)
        require(self.check_idle()["sessionId"] == self.session, "station_completion_unconfirmed")


class ACP:
    args = ["acp"]

    def __init__(self, wire: Wire, record: dict[str, Any], previous: str | None, servers: list[dict[str, Any]]):
        self.wire = wire
        info = wire.rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {}}, acp=True)
        require(type(info.get("protocolVersion")) is int and info["protocolVersion"] == 1, "station_acp_version_unsupported")
        params = {"cwd": record["project"], "mcpServers": servers}
        if previous:
            require(info.get("agentCapabilities", {}).get("loadSession") is True, "station_resume_unsupported")
            session_info = wire.rpc("session/load", {**params, "sessionId": previous}, acp=True)
            self.session = previous
        else:
            session_info = wire.rpc("session/new", params, acp=True)
            self.session = _session(session_info["sessionId"])
        options = session_info.get("configOptions", [])
        for field, category in (("model", "model"), ("effort", "thought_level")):
            value = record["agent"].get(field)
            if not value:
                continue
            choices = [opt for opt in options if opt.get("category") == category and opt.get("type") == "select"]
            require(len(choices) == 1, "station_acp_selection_unsupported")
            option = choices[0]
            available = [v for item in option["options"] for v in item.get("options", [item])]
            require(any(v.get("value") == value for v in available), "station_acp_selection_unsupported")
            reply = wire.rpc("session/set_config_option", {"sessionId": self.session, "configId": option["id"], "value": value}, acp=True)
            options = reply.get("configOptions", [])
            require(any(opt["id"] == option["id"] and opt.get("currentValue") == value for opt in options),
                    "station_acp_selection_unconfirmed")

    def deliver(self, text: str) -> None:
        def update(item: dict[str, Any]) -> None:
            require(item.get("method") == "session/update" and item.get("params", {}).get("sessionId") == self.session,
                    "station_turn_identity_conflict")
        result = self.wire.rpc("session/prompt", {"sessionId": self.session, "prompt": [{"type": "text", "text": text}]},
                               acp=True, observe=update, turn=True)
        require(result.get("stopReason") == "end_turn", "station_completion_unconfirmed")
