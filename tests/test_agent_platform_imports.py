import subprocess
import sys
from pathlib import Path


def test_public_commands_import_without_posix_locking(tmp_path):
    # CLI discovery works without flock. An unsupported station refuses before touching its home.
    import csk

    source = Path(csk.__file__).resolve().parents[1]
    program = """
import contextlib, io, os, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
sys.modules["fcntl"] = None
from csk import agent_cli, agent_native, cli, station_hooks
from csk.station_store import StationError
if os.name == "posix":
    agent_cli.os = agent_native.os = SimpleNamespace(name="nt")
with contextlib.redirect_stdout(io.StringIO()) as output:
    assert cli.main(["agents"]) == 0 and "profile" in output.getvalue()
with contextlib.redirect_stderr(io.StringIO()) as output:
    assert cli.main(["station", "list"]) == 2
    assert "station_named_pipe_unsupported" in output.getvalue()
root = Path(sys.argv[2])
with contextlib.redirect_stderr(io.StringIO()) as output:
    assert cli.main(["profile", "install", str(root)]) == 2
    assert "environment_platform_unsupported" in output.getvalue()
try:
    with agent_native._lock(root, True):
        raise AssertionError("native POSIX lock was acquired")
except StationError as exc:
    assert str(exc) == "station_named_pipe_unsupported"
assert not root.exists()
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", program, str(source), str(tmp_path / "station")],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
