"""Offline GUI projection and incarnation tests use no real host process or application."""
import json
import os
from pathlib import Path
import socket
from types import SimpleNamespace
import pytest

from csk import station_gui as gui
from csk.station_store import StationError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX projection and symlink fixtures")


# A placeholder checks the variable at launch and never places the value in emitted native config.
def test_gui_references(tmp_path, monkeypatch):
    rec = {"id":"fixture", "mail":{"plugin":"none"}}
    spec = {"tool": {"transport":"stdio", "command":"fake", "args":[], "env_names":["TEST_GUI_REF"]}}
    monkeypatch.delenv("TEST_GUI_REF", raising=False)
    with pytest.raises(StationError, match="^mcp_env_reference_unset$"):
        gui.servers(rec, tmp_path, spec)
    monkeypatch.setenv("TEST_GUI_REF", "only-a-fixture")
    entries, passed = gui.servers(rec, tmp_path, spec)
    assert entries["tool"]["env"] == {"TEST_GUI_REF":"${TEST_GUI_REF}"}
    assert "only-a-fixture" not in json.dumps(entries)
    assert passed == {"TEST_GUI_REF": "only-a-fixture"}


# Unowned MCP and unrelated settings survive, owned denies reconcile, and overwritten claims refuse.
def test_gui_projection(tmp_path):
    root = tmp_path.resolve()
    home = root / "managed"
    auth = root / "records"
    home.mkdir(mode=0o700)
    auth.mkdir(mode=0o700)
    settings = home / "settings.json"
    settings.write_text('{"permissions":{"deny":["Write"]},"extra":true}')
    data = home / ".claude.json"
    data.write_text('{"mcpServers":{"user":{}},"other":true}')
    desired = {"tool": {"command":"fake", "args":[]}}
    policy = {"tools":["Read"], "servers":["closed"]}
    gui.project_surface(root, home, auth, desired, policy)
    assert json.loads(data.read_bytes())["mcpServers"] == {"user":{}, **desired}
    assert json.loads(settings.read_bytes()) == {"permissions":{"deny":["Write","Read","mcp__closed"]},
                                                "deniedMcpServers":[{"serverName":"closed"}], "extra":True}
    data.write_text('{"mcpServers":{"user":{},"tool":{"changed":true}}}')
    before = data.read_bytes()
    with pytest.raises(StationError, match="^gui_projection_drift$"):
        gui.project_surface(root, home, auth, desired, policy)
    assert data.read_bytes() == before


# Project settings widening fails even though the personal-level deny still exists.
def test_gui_project(tmp_path):
    p = tmp_path / ".claude"
    p.mkdir()
    f = p / "settings.local.json"
    f.write_text('{"disableBundledSkills":true}')
    gui.check_project(tmp_path)
    f.write_text('{"enabledPlugins":{"foreign":true}}')
    with pytest.raises(StationError, match="^surface_project_widening$"):
        gui.check_project(tmp_path)


# Confirmed main process exit alone cannot release a GUI home while another process holds its binding.
def test_gui_release(tmp_path):
    adapter = gui.GUI.__new__(gui.GUI)
    adapter.reserved = True
    adapter.home = adapter.data = tmp_path
    adapter.guard = tmp_path / "gui-holder"
    adapter.guard.touch()
    adapter.observed = (7,)
    adapter.child = SimpleNamespace(pid=7, poll=lambda: 0)
    adapter.observer = SimpleNamespace(identity=lambda _: None, empty=lambda _: False)
    assert not adapter.stop() and adapter.guard.exists()
    adapter.observer.empty = lambda _: True
    assert adapter.stop() and not adapter.guard.exists()
    with pytest.raises(StationError, match="^gui_delivery_stub$"):
        adapter.deliver("message", "next_turn", None)
    assert adapter.capabilities() == ["notify-human"]


# Missing occupancy evidence refuses before touching kernel process arguments or starting a real GUI.
def test_gui_observation_stub(tmp_path):
    with pytest.raises(StationError, match="^gui_home_observer_stub$"):
        observer = gui.DarwinObserver.__new__(gui.DarwinObserver)
        observer.occupancy = tmp_path / "not-installed"
        observer.check_provider()


# A project-controlled MCP declaration and malformed per-project plugin settings both refuse pre-launch.
def test_gui_project_mcp(tmp_path):
    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers":{"project-tool":{}}}')
    with pytest.raises(StationError, match="^surface_project_widening$"):
        gui.check_project(tmp_path)
    cfg.unlink()
    folder = tmp_path / ".claude"
    folder.mkdir()
    (folder / "settings.json").write_text('{"enabledPlugins":[]}')
    with pytest.raises(StationError, match="^surface_project_widening$"):
        gui.check_project(tmp_path)


# A task-owned fake app advertises its own singleton, receives only the profile home,
# and keeps custody after exit until an independent occupancy source observes an empty home.
@pytest.mark.skipif(os.sys.platform != "darwin", reason="Darwin GUI wiring; process and observer are fake")
def test_gui_process_boundary(tmp_path, monkeypatch):
    import sys
    from csk.agent_env import managed_home, _state, ensure_profile_idle
    base = tmp_path.resolve()
    root = base / "manager"
    path = root / "stations" / "bench"
    path.mkdir(parents=True, mode=0o700)
    home = managed_home(root, "claude_code", "role")
    home.mkdir(parents=True, mode=0o700)
    authority = _state(root, "role", "claude_code")
    authority.mkdir(parents=True, mode=0o700)
    app = base / "desktop-fixture"
    app.write_text("#!" + sys.executable + "\n" + """import os,socket,sys,time
from pathlib import Path
data=Path(sys.argv[1].split('=',1)[1])
(data/'SingletonLock').symlink_to(socket.gethostname()+'-'+str(os.getpid()))
(data/'start-home').write_text(os.environ['CLAUDE_CONFIG_DIR'])
while True: time.sleep(.1)
""")
    app.chmod(0o700)
    monkeypatch.setattr(gui,"trusted_bundle",lambda:app)
    monkeypatch.setattr(gui,"load_profile",lambda *_: {"mcp":{}, "providers":{}, "models":{}})
    class Observer:
        def __init__(self, _): self.occupied = False
        def empty(self, _): return not self.occupied
        def identity(self, pid):
            try: os.kill(pid,0)
            except ProcessLookupError: return None
            return (pid,os.getuid(),"fake-boot",7,8,str(app))
        def has_home(self, pid, h): return h==home
    monkeypatch.setattr(gui,"DarwinObserver",Observer)
    rec = {"id":"bench","kind":"gui","profile":"role","project":str(base),
           "agent":{"env_id":"claude_code","model":None,"effort":None}, "mail":{"plugin":"none"}}
    with (authority / "lease").open("w") as fd:
        runtime = gui.GUI(rec,{"env":{"CLAUDE_CONFIG_DIR":str(home)}},path,fd.fileno())
        runtime.fresh_home = True
        try:
            runtime.start()
            assert runtime.bound and json.loads(runtime.guard.read_bytes())["phase"]=="bound"
            assert (runtime.data / "start-home").read_text() == str(home)
            with pytest.raises(ValueError, match="^environment_home_leased$"):
                ensure_profile_idle(root,"role")
            runtime.observer.occupied = True
            assert not runtime.stop()
            assert runtime.guard.exists()
            runtime.observer.occupied = False
            assert runtime.stop() and not runtime.guard.exists()
        finally:
            if runtime.child and runtime.child.poll() is None:
                runtime.child.terminate()
                runtime.child.wait(timeout=5)
