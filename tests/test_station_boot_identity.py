import subprocess

import pytest

from csk import station_gui_observer as observer


# An inaccessible or invalid boot identity cannot authorize a lease or escape as a traceback.
@pytest.mark.parametrize("reply", [
    b"invalid\n",
    subprocess.CalledProcessError(1, "sysctl"),
    subprocess.TimeoutExpired("sysctl", 3),
    PermissionError("denied"),
    b"008AD3C5-7940-42B0-A10E-3535F8D796CC\n",
])
def test_station_boot_identity(tmp_path, monkeypatch, reply):
    monkeypatch.setattr(observer.ctypes, "CDLL", lambda *args, **kwargs: object())

    def read_identity(*args, **kwargs):
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(observer.subprocess, "check_output", read_identity)
    if isinstance(reply, bytes) and reply.startswith(b"008A"):
        assert observer.DarwinObserver(tmp_path).boot == "008ad3c5-7940-42b0-a10e-3535f8d796cc"
    else:
        with pytest.raises(observer.StationError, match="^gui_process_observation_unknown$"):
            observer.DarwinObserver(tmp_path)
    assert list(tmp_path.iterdir()) == []
