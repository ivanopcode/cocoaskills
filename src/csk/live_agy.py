"""A new child receives its initial request; subsequent requests need an idle result."""
from __future__ import annotations

from typing import Any
from .live_protocol import Wire
from .station_store import name, require


class Agy:
    args = ["--print", "--input-format", "stream-json", "--output-format", "stream-json", "--disable-slash-commands"]

    def __init__(self, wire: Wire, record: dict[str, Any], previous: str | None):
        self.wire = wire
        self.session = previous or ""
        self.model = record["agent"].get("model")
        self.initialized = False

    def deliver(self, text: str) -> None:
        if self.initialized:
            require(not self.wire.pending(), "station_readiness_unknown")
        self.wire.send({"event": "user", "message": {"content": text}})
        if not self.initialized:
            def init(item: dict[str, Any]) -> bool:
                require(item.get("event") == "init", "station_initialize_unconfirmed")
                observed = name(item.get("conversation_id"))
                require(not self.session or self.session == observed, "station_resume_unconfirmed")
                require(isinstance(item.get("init"), dict) and item["init"].get("model")
                        and (not self.model or item["init"]["model"] == self.model), "station_model_unconfirmed")
                self.session = observed
                return True
            self.wire.until(init, turn=True)
            self.initialized = True

        def result(item: dict[str, Any]) -> bool:
            event = item.get("event")
            require(isinstance(event, str) and event not in {"init", "error"} and
                    item.get("conversation_id", self.session) == self.session, "station_turn_identity_conflict")
            if event != "result":
                return False
            body = item.get("result", {})
            require(body.get("conversation_id") == self.session and body.get("status") == "SUCCESS",
                    "station_completion_unconfirmed")
            return True
        self.wire.until(result, turn=True)
        require(not self.wire.buffer, "station_readiness_unknown")
