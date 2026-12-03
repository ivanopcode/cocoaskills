"""Read-only attach to the selected hosted OpenCode session, through station control."""
from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import sys
import threading
import time
import uuid
from typing import Any

from .station_control import request
from .station_store import StationError, require


class Observer:
    def __init__(self) -> None:
        self.epoch = uuid.uuid4().hex
        self.serial = 0
        self.events: deque[dict[str, Any]] = deque(maxlen=128)
        self.lock = threading.Lock()

    def note(self, kind: str, session: str) -> None:
        # Only validated session identity and protocol phase enter the observation channel.
        with self.lock:
            self.serial += 1
            self.events.append({"event": kind, "session": session, "sequence": self.serial})

    def since(self, epoch: str, after: int) -> dict[str, Any]:
        require(type(after) is int and after >= 0, "station_observer_cursor_invalid")
        with self.lock:
            require(epoch == "" or epoch == self.epoch, "station_observer_epoch_changed")
            require(after <= self.serial, "station_observer_cursor_invalid")
            lost = max(0, self.serial - len(self.events) - after)
            return {"epoch": self.epoch, "sequence": self.serial, "lost": lost,
                    "events": [dict(event) for event in self.events if event["sequence"] > after]}


def watch(path: Path) -> int:
    epoch = ""
    cursor = 0
    try:
        while True:
            result = request(path, {"op":"observe","epoch":epoch,"after":cursor})
            if not epoch:
                print(json.dumps({"observer":"opencode-server","epoch":result["epoch"],"mode":"read-only"}), flush=True)
            if result["lost"]:
                print(json.dumps({"events_missed":result["lost"]}), flush=True)
            for event in result["events"]:
                print(json.dumps(event), flush=True)
            epoch, cursor = result["epoch"], result["sequence"]
            time.sleep(0.5)
    except KeyboardInterrupt:
        return 0
    except (OSError, StationError):
        print("station_observer_disconnected", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(watch(Path(sys.argv[1])))
