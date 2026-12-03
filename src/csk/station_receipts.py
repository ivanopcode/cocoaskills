"""Validate a completed headless process's structured, session-specific receipt."""
from __future__ import annotations

from typing import BinaryIO
from . import protocol_json
from .station_store import name, require


def completed(env_id: str, output: BinaryIO, previous: str | None, project: str) -> str:
    if env_id == "claude_code":
        row = protocol_json.loads(output.read())
        require(isinstance(row, dict) and row.get("type") == "result" and row.get("subtype") == "success"
                and row.get("is_error") is False, "station_turn_unconfirmed")
        sid = name(row.get("session_id"))
    else:
        events = [protocol_json.loads(line) for line in output if line.strip()]
        require(events and all(isinstance(row, dict) for row in events), "station_turn_unconfirmed")
        if env_id == "antigravity":
            require(events[0].get("event") == "init" and events[-1].get("event") == "result",
                    "station_turn_unconfirmed")
            sid = name(events[0].get("conversation_id"))
            require(all(e.get("event") not in {"init", "result", "error"} for e in events[1:-1]) and
                    all(e.get("conversation_id", sid) == sid for e in events), "station_session_unknown")
            result = events[-1].get("result", {})
            require(result.get("status") == "SUCCESS" and result.get("conversation_id") == sid, "station_turn_unconfirmed")
        elif env_id == "pi":
            header = events[0]
            require(header.get("type") == "session" and header.get("cwd") == project, "station_session_unknown")
            sid = name(header.get("id"))
            kinds = [e.get("type") for e in events]
            require(kinds.count("session") == 1 and "agent_start" in kinds and "agent_end" in kinds, "station_turn_unconfirmed")
            ends = [e.get("message", {}) for e in events if e.get("type") == "message_end"]
            require(ends and ends[-1].get("role") == "assistant" and ends[-1].get("stopReason") == "stop",
                    "station_turn_unconfirmed")
            require(max(i for i,k in enumerate(kinds) if k == "agent_end") >
                    max(i for i,k in enumerate(kinds) if k == "message_end"), "station_turn_unconfirmed")
        elif env_id == "codex_cli":
            starts = [e for e in events if e.get("type") == "thread.started"]
            require(len(starts) == 1, "station_session_unknown")
            sid = name(starts[0].get("thread_id"))
            require(events[-1].get("type") == "turn.completed" and
                    not any(e.get("type") in {"turn.failed", "error"} for e in events), "station_turn_unconfirmed")
        else:
            require(env_id == "opencode", "station_runtime_unsupported")
            ids = {e["sessionID"] for e in events if "sessionID" in e}
            require(len(ids) == 1, "station_session_unknown")
            sid = name(ids.pop())
            steps = [e for e in events if e.get("type") == "step_finish"]
            require(steps and steps[-1].get("part", {}).get("reason") == "stop" and
                    not any(e.get("type") == "error" for e in events), "station_turn_unconfirmed")
    require(previous is None or previous == sid, "station_session_unknown")
    return sid
