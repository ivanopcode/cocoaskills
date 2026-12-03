"""Transfer private headless input only after custody is bound, and bound output as it arrives."""
from __future__ import annotations

import os
import selectors
import subprocess
import time

from .station_store import require

MAX_RECEIPT = 8 * 1024 * 1024


def exchange_turn(child: subprocess.Popen[bytes], payload: bytes) -> bytes:
    require(os.name == "posix", "station_named_pipe_unsupported")
    assert child.stdin is not None and child.stdout is not None
    pending = memoryview(payload)
    output = bytearray()
    deadline = time.monotonic() + 900
    with child.stdin, child.stdout, selectors.DefaultSelector() as selector:
        os.set_blocking(child.stdin.fileno(), False)
        os.set_blocking(child.stdout.fileno(), False)
        selector.register(child.stdout, selectors.EVENT_READ)
        if pending:
            selector.register(child.stdin, selectors.EVENT_WRITE)
        else:
            child.stdin.close()
        while selector.get_map():
            remaining = deadline - time.monotonic()
            require(remaining > 0, "station_turn_timeout")
            events = selector.select(remaining)
            require(events, "station_turn_timeout")
            for key, mask in events:
                if mask == selectors.EVENT_WRITE:
                    try:
                        count = os.write(key.fd, pending[:65536])
                    except BlockingIOError:
                        continue
                    require(count > 0, "station_turn_unconfirmed")
                    pending = pending[count:]
                    if not pending:
                        selector.unregister(child.stdin)
                        child.stdin.close()
                else:
                    try:
                        chunk = os.read(key.fd, min(65536, MAX_RECEIPT + 1 - len(output)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(child.stdout)
                    else:
                        output.extend(chunk)
                        require(len(output) <= MAX_RECEIPT, "station_result_oversize")
    require(child.wait(timeout=max(0, deadline - time.monotonic())) == 0, "station_turn_unconfirmed")
    return bytes(output)
