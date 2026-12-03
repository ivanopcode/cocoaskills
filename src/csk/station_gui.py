"""Claude Desktop station instance and its private native-user-config projection."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

from . import agent_env, config, protocol_json
from .agent_env_adapters import wire
from .agent_profiles import load_profile
from .locking import ManagerHomeLock
from .station_control import mail_descriptor
from .station_gui_observer import DarwinObserver, singleton
from .station_store import Record, StationError, name, private, require

APP = Path("/Applications/Claude.app")
TEAM = "Q6L2SF6YDW"
BUNDLE = "com.anthropic.claudefordesktop"
CAP_ORDER = ("deliver:native", "deliver:server", "deliver:mcp-push", "deliver:turn-boundary", "notify-human")


def read_json(path: Path) -> Record:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    require(not path.is_symlink() and path.is_file() and info.st_nlink == 1 and
            info.st_uid == os.getuid() and not info.st_mode & 0o022, "gui_config_untrusted")
    data = protocol_json.loads(protocol_json.read_bytes(path, follow_symlinks=False))
    require(isinstance(data, dict), "gui_config_untrusted")
    return dict(data)


def check_project(project: Path) -> None:
    require(not os.path.lexists(project / ".mcp.json"), "surface_project_widening")
    cfg = project / ".claude"
    require(not cfg.is_symlink(), "surface_project_widening")
    for leaf in ("settings.json", "settings.local.json"):
        data = read_json(cfg / leaf)
        require(all(isinstance(data.get(k, {}), dict) for k in ("enabledPlugins","skillOverrides")),
                "surface_project_widening")
        wider = (data.get("disableBundledSkills") is False or any(v != "off" for v in data.get("skillOverrides", {}).values())
                 or any(v is True for v in data.get("enabledPlugins", {}).values())
                 or any(k in data for k in ("allowedMcpServers", "enableAllProjectMcpServers", "enabledMcpjsonServers", "env")))
        require(not wider, "surface_project_widening")


def trusted_bundle() -> Path:
    require(sys.platform == "darwin" and APP.resolve() == APP and APP.is_dir(), "host_bundle_untrusted")
    predicate = f'anchor apple generic and identifier "{BUNDLE}" and certificate leaf[subject.OU] = "{TEAM}"'
    result = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + predicate, str(APP)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    exe = APP / "Contents/MacOS/Claude"
    require(result.returncode == 0 and exe.resolve() == exe and os.access(exe, os.X_OK), "host_bundle_untrusted")
    return exe


def servers(rec: Record, path: Path, specs: Record) -> tuple[Record, dict[str, str]]:
    selected: Record = {}
    variables = {}
    for key, spec in specs.items():
        name(key)
        entry = {k: spec[k] for k in ("type", "args", "command", "url") if k in spec}
        entry["type"] = spec["transport"]
        names = spec.get("env_names", [])
        if names:
            require(entry["type"] == "stdio", "gui_http_secret_channel_unsupported")
            entry["env"] = {}
            for keyname in names:
                require(bool(os.environ.get(keyname)), "mcp_env_reference_unset")
                variables[keyname] = os.environ[keyname]
                entry["env"][keyname] = "${" + keyname + "}"
        selected[key] = entry
    if rec["mail"]["plugin"] != "none":
        require("csk-mail" not in selected, "station_mail_mcp_conflict")
        selected["csk-mail"] = mail_descriptor(rec, path)
    return selected, variables


def project_surface(root: Path, home: Path, authority: Path, desired: Record, policy: Record) -> None:
    """Own individual MCP entries and added denies. Publish all documents in one manager transaction."""
    local = home / ".claude.json"
    settings = home / "settings.json"
    receipt = authority / "gui-projection.json"
    with ManagerHomeLock(root) as lock:
        previous = read_json(receipt)
        user = read_json(local)
        config = read_json(settings)
        before_user, before_config = wire(user), wire(config)
        entries = user.setdefault("mcpServers", {})
        require(isinstance(entries, dict), "gui_config_untrusted")
        for key, digest in previous.get("servers", {}).items():
            require(key in entries and hashlib.sha256(wire(entries[key])).hexdigest() == digest,
                    "gui_projection_drift")
            del entries[key]
        require(not set(entries).intersection(desired), "gui_projection_conflict")
        entries.update(desired)
        owned: Record = {"servers": {k: hashlib.sha256(wire(v)).hexdigest() for k,v in desired.items()}}
        if not desired and not entries:
            user.pop("mcpServers", None)
        deny = list(dict.fromkeys([*policy["tools"], *("mcp__" + s for s in policy["servers"])]))
        for key, new, old in (("permissions", deny, "tools"), ("deniedMcpServers",
                              [{"serverName": n} for n in policy["servers"]], "servers_denied")):
            if not new and not previous.get(old):
                continue
            target = (config.setdefault(key, {}).setdefault("deny", []) if key == "permissions"
                      else config.setdefault(key, []))
            require(isinstance(target, list), "gui_config_untrusted")
            for item in previous.get(old, []):
                require(item in target, "gui_projection_drift")
                target.remove(item)
            added = [x for x in new if x not in target]
            target.extend(added)
            owned[old] = added
        changes: dict[Path, agent_env.Payload] = {}
        if wire(user) != before_user:
            changes[local] = wire(user)
        if wire(config) != before_config:
            changes[settings] = wire(config)
        if previous != owned:
            changes[receipt] = wire(owned)
        agent_env._publish(root, lock, changes)


class GUI:
    def __init__(self, rec: Record, fragment: Record, path: Path, fd: int):
        require(rec["agent"]["env_id"] == "claude_code" and sys.platform == "darwin", "gui_host_platform_unsupported")
        require(not fragment.get("system_prompt"), "gui_system_prompt_channel_unsupported")
        require(not any(rec["agent"][k] for k in ("model", "effort")), "gui_model_selection_unsupported")
        self.rec, self.path, self.fd = rec, path, fd
        root = path.parent.parent
        self.home = agent_env.managed_home(root, "claude_code", rec["profile"])
        require(fragment["env"].get("CLAUDE_CONFIG_DIR") == str(self.home), "gui_home_mismatch")
        self.authority = agent_env._state(root, rec["profile"], "claude_code")
        self.data = root / "hosts/claude_desktop" / rec["profile"]
        self.guard = self.authority / "gui-holder"
        self.child: subprocess.Popen[bytes] | None = None
        self.reserved = False
        self.bound = False
        self.fresh_home = False
        self.observer: Any = None
        self.observed: Any = None

    def start(self) -> None:
        exe = trusted_bundle()
        root = self.path.parent.parent
        cfg = config.config_path()
        effective = config.load_config(cfg if cfg.parent == root else root / "config.json", quiet=True)
        require(effective.security_posture != "hardened", "host_env_unbounded")
        check_project(Path(self.rec["project"]))
        profile = load_profile(root, self.rec["profile"], "claude_code")
        from .agent_run import _defaults
        defaults = _defaults(root, "claude_code")
        require(not profile["models"].get("claude_code") and not profile["providers"].get("claude_code")
                and not defaults.get("model") and not defaults.get("effort"), "gui_model_selection_unsupported")
        desired, passed = servers(self.rec, self.path, profile["mcp"])
        new_data = not os.path.lexists(self.data)
        agent_env._directory(root, self.data, create=True)
        private(self.data, directory=True)
        desktop = read_json(self.data / "claude_desktop_config.json")
        require("CLAUDE_CONFIG_DIR" not in json.dumps(desktop), "host_config_override_present")
        self.observer = DarwinObserver(self.authority)
        require(singleton(self.data) is None, "host_instance_running")
        if not (new_data and self.fresh_home):
            require(self.observer.empty(self.home), "host_instance_running")
        with os.fdopen(os.open(self.guard, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
            self.reserved = True
            f.write(wire({"kind":"gui-host", "station":self.rec["id"], "phase":"prepared"}))
            f.flush()
            os.fsync(f.fileno())
        policy = self.rec.get("gui_surface", {"tools": [], "servers": []})
        project_surface(root, self.home, self.authority, desired, policy)
        env = {k: os.environ[k] for k in ("HOME","USER","LOGNAME","LANG","TMPDIR","PATH") if k in os.environ}
        env.update(passed, CLAUDE_CONFIG_DIR=str(self.home))
        self.child = subprocess.Popen([str(exe), "--user-data-dir=" + str(self.data)], env=env,
                                     cwd=self.rec["project"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=(self.fd,))
        for _ in range(60):
            if self.child.poll() is not None:
                break
            if singleton(self.data) == self.child.pid:
                ident = self.observer.identity(self.child.pid)
                if ident and ident[-1] == str(exe) and self.observer.has_home(self.child.pid, self.home):
                    # The reservation remains present across the atomic prepared-to-bound change.
                    with ManagerHomeLock(root) as lock:
                        agent_env._publish(root, lock, {self.guard:wire({"kind":"gui-host", "station":self.rec["id"],
                            "phase":"bound", "pid":ident[0], "uid":ident[1], "boot_id":ident[2],
                            "start_time":{"sec":str(ident[3]),"usec":ident[4]}})})
                    self.observed = ident
                    self.bound = True
                    return
            time.sleep(.1)
        raise StationError("host_launch_unverified")

    def status(self) -> str:
        # App liveness never implies session readiness.
        return "parked"

    def capabilities(self) -> list[str]:
        return ["notify-human"]

    def notify_pending(self, count: int) -> None:
        subprocess.run(["/usr/bin/osascript", "-e",
                        f'display notification "{count} queued messages" with title "CocoaSkills station {self.rec["id"]}"'],
                       stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True, timeout=5)

    def deliver(self, text: str, mode: str, session: str | None) -> None:
        raise StationError("gui_delivery_stub")

    def stop(self) -> bool:
        if not self.reserved:
            return True
        if self.child and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                return False
        if self.child:
            if self.observed and self.observer.identity(self.child.pid) == self.observed:
                return False
            lock = singleton(self.data)
            if lock and self.observer.identity(lock) is not None:
                return False
            if not self.observer.empty(self.home):
                return False
        self.guard.unlink()
        self.reserved = False
        return True


def open_runtime(record: Record, fragment: Record, station_dir: Path, *, lease_fd: int) -> GUI:
    return GUI(record, fragment, station_dir, lease_fd)
