"""A trusted interactive vendor login owns its own terminal and token storage."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from .agent_env import _settings, _profile, _ownership, _state, home_lease, managed_home, resolve_environment
from .agent_env_origin import origin
from .agent_env_adapters import ADAPTERS, credential_policy, login_readiness
from . import config

LOGIN = {"claude_code": ["auth", "login"], "codex_cli": ["login"], "muse": ["login"]}


def login(root: Path, env_id: str, profile: str | None = None) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()) or {"CI", "GITHUB_ACTIONS"}.intersection(os.environ):
        print("environment_login_interactive_required", file=sys.stderr)
        return 2
    if env_id not in LOGIN:
        raise ValueError("environment_login_unsupported")
    fragment = resolve_environment(root, env_id, profile)
    name = fragment["profile"]["name"]
    home = managed_home(root, env_id, name)
    previous, _ = _ownership(root, home, _state(root, name, env_id), False)
    source, _ = origin(root, home, env_id, _profile(root, name, env_id), previous)
    record, link, store = credential_policy(env_id, name, _settings(root), source)
    if record["isolation"] != "isolated":
        raise ValueError("environment_login_shared_use_native")
    # Refuse inherited token selection: this ceremony specifically authorizes a home-owned login.
    conflicts = {"claude_code": {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"},
                 "codex_cli": {"OPENAI_API_KEY", "CODEX_API_KEY"}, "muse": {"MUSE_API_KEY"}}
    if any(key in os.environ for key in conflicts[env_id]):
        raise ValueError("environment_credential_conflict")
    path = shutil.which(ADAPTERS[env_id].executable)
    if not path:
        raise ValueError("environment_executable_missing")
    exe = Path(path).resolve(strict=True)
    banned = [root.resolve(), config.load_config(quiet=True).skills_root.resolve(), Path.cwd().resolve()]
    if any(exe.is_relative_to(prefix) for prefix in banned) or ".agents" in exe.parts:
        raise ValueError("environment_login_executable_untrusted")
    with home_lease(root, env_id, name) as lease, tempfile.TemporaryDirectory(prefix="csk-login-") as neutral:
        if resolve_environment(root, env_id, name) != fragment:
            raise ValueError("environment_generation_changed")
        argv = [str(exe)]
        if env_id == "codex_cli":
            for key, value in (store or {}).get("config_overrides", {}).items():
                argv += ["-c", key + "=" + json.dumps(value)]
        # Preserve the operator's terminal/display and login session; omit provider, shell-loader and project overrides.
        allowed = {"HOME", "USER", "LOGNAME", "LANG", "TERM", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                   "DBUS_SESSION_BUS_ADDRESS", "TMPDIR", "SYSTEMROOT", "USERPROFILE"}
        env = {key: os.environ[key] for key in allowed if key in os.environ}
        env.update(fragment["env"])
        env["PATH"] = os.defpath
        result = subprocess.run(argv + LOGIN[env_id], cwd=neutral, env=env, pass_fds=(lease,))
        if result.returncode:
            print("environment_login_child_failed", file=sys.stderr)
            return result.returncode if result.returncode > 0 else 128 - result.returncode
        row = login_readiness(managed_home(root, env_id, name), record, link, store)
        print(json.dumps(row))
        return 0 if row["login"] == "present" else 1


def command(args: argparse.Namespace) -> int:
    try:
        return login(config.config_path().parent, args.env_id, args.profile)
    except (ValueError, config.ConfigError) as exc:
        from .terminal import terminal_text
        print(terminal_text(exc), file=sys.stderr)
        return 1


def register_login(commands: Any) -> None:
    parser = commands.add_parser("login", help="Open an isolated vendor login from a terminal")
    parser.add_argument("env_id", choices=sorted(ADAPTERS))
    parser.add_argument("--profile")
    parser.set_defaults(agent_handler=command)


def register_credential(commands: Any) -> None:
    parser = commands.add_parser("credential", help="Inspect availability of owner-managed setup-token custody")
    actions = parser.add_subparsers(dest="credential_action", required=True)
    for action in ("enrol", "status", "revoke"):
        child = actions.add_parser(action)
        child.add_argument("--node", required=True)
        if action == "enrol":
            child.add_argument("env_id", choices=["claude_code"])
            child.add_argument("--token-stdin", action="store_true", required=True)
            child.add_argument("--issued-at")
        child.set_defaults(agent_handler=credential_stub)


def credential_stub(args: argparse.Namespace) -> int:
    from .identifiers import is_valid_identifier
    if not is_valid_identifier(args.node):
        raise ValueError("usage")
    # All three calls refuse before stdin, keychain, filesystem or process access.
    raise ValueError("credential_node_custody_stub")
