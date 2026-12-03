"""Trusted builtin entry points, including source checkouts without installed metadata."""
from __future__ import annotations

import importlib.metadata
from typing import Any
from .station_store import StationError


RUNTIMES = {
    "headless-resume": "csk.station_runtime:Headless",
    "gui": "csk.station_gui:open_runtime",
    "opencode-server": "csk.agent_opencode:open_runtime",
    "live": "csk.live_runtime:open_runtime",
}
MAIL = {"a2a": "csk.station_mail:A2A", "file-queue": "csk.station_mail:FileQueue", "none": "csk.station_mail:NoMail"}


def builtin(group: str, name: str) -> Any:
    values = RUNTIMES if group == "runtime" else MAIL
    if name not in values:
        raise StationError("station_plugin_unknown")
    full_group = "csk.station." + group
    try:
        dist = importlib.metadata.distribution("cocoaskills")
        entries = list(dist.entry_points.select(group=full_group, name=name))
    except importlib.metadata.PackageNotFoundError:
        entries = []
    if entries:
        if len(entries) != 1 or entries[0].value != values[name]:
            raise StationError("station_plugin_untrusted")
        return entries[0].load()
    return importlib.metadata.EntryPoint(name=name, group=full_group, value=values[name]).load()
