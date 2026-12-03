"""Profile-owned model choices. Credential references stay inert during projection."""
from __future__ import annotations

import json
import re
import tomllib
from typing import Any
from urllib.parse import urlsplit

from .mcp_declarations import _check_env_name, _url_problem

ENVIRONMENTS = {"claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"}
PROVIDER_FILES = {"pi": "models.json", "codex_cli": "config.toml", "opencode": "opencode.json"}


def _name(value: Any, pattern: str) -> bool:
    return isinstance(value, str) and len(value) <= 256 and bool(re.fullmatch(pattern, value))


def validate(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("profile_models_invalid")
    if data.keys() - {"schema_version", "models", "providers"}:
        raise ValueError("profile_models_invalid")
    models = data.get("models", {})
    if not isinstance(models, dict) or models.keys() - ENVIRONMENTS:
        raise ValueError("profile_models_invalid")
    for selection in models.values():
        if not isinstance(selection, dict) or not selection or selection.keys() - {"model", "effort"}:
            raise ValueError("profile_models_invalid")
        if not all(_name(v, r"[a-zA-Z0-9][a-zA-Z0-9_./:@+\-]*") for v in selection.values()):
            raise ValueError("profile_models_invalid")
    providers = data.get("providers", {})
    if not isinstance(providers, dict) or providers.keys() - PROVIDER_FILES.keys():
        raise ValueError("profile_providers_invalid")
    for group in providers.values():
        if not isinstance(group, dict):
            raise ValueError("profile_providers_invalid")
        for ident, entry in group.items():
            if not _name(ident, r"[A-Za-z][a-zA-Z0-9_-]{0,63}") or not isinstance(entry, dict):
                raise ValueError("profile_providers_invalid")
            if entry.keys() == {"endpoint", "keyring", "models"}:
                raise ValueError("profile_provider_keyring_stub")
            if entry.keys() != {"endpoint", "env_name", "models"}:
                raise ValueError("profile_providers_invalid")
            endpoint = entry["endpoint"]
            if not isinstance(endpoint, str) or len(endpoint) > 2048 or re.search(r"[\s\\\x00-\x1f\x7f]", endpoint):
                raise ValueError("profile_provider_endpoint_invalid")
            url = urlsplit(endpoint)
            if _url_problem(endpoint, allow_query_fragment=False) or url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment:
                raise ValueError("profile_provider_endpoint_invalid")
            if not _name(entry["env_name"], r"[A-Z_][A-Z0-9_]*"):
                raise ValueError("profile_provider_env_invalid")
            _check_env_name(entry["env_name"], "provider.env_name")
            values = entry["models"]
            if not isinstance(values, list) or not values or not all(_name(m, r"[a-zA-Z0-9][a-zA-Z0-9_./:+\-]*") for m in values) or len(values) != len(set(values)):
                raise ValueError("profile_provider_models_invalid")
    return {"models": models, "providers": providers}


def provider_files(profile_data: dict[str, Any], env_id: str, seed_files: dict[str, bytes]) -> dict[str, bytes]:
    group = profile_data.get("providers", {}).get(env_id, {})
    if not group:
        return {}
    filename = PROVIDER_FILES[env_id]
    seed = seed_files.get(filename, b"")
    if env_id == "codex_cli":
        base = tomllib.loads(seed.decode())
        existing = base.get("model_providers", {})
        if not isinstance(existing, dict) or group.keys() & existing.keys():
            raise ValueError("profile_provider_collision")
        tables = []
        for ident, entry in sorted(group.items()):
            tables.extend(["", f"[model_providers.{ident}]", f"name = {json.dumps(ident)}",
                           f"base_url = {json.dumps(entry['endpoint'])}", f"env_key = {json.dumps(entry['env_name'])}",
                           'wire_api = "responses"'])
        result = seed + ("\n".join(tables) + "\n").encode()
        tomllib.loads(result.decode())
        return {filename: result}
    native = json.loads(seed) if seed else {}
    if not isinstance(native, dict):
        raise ValueError("profile_provider_collision")
    providers = native.setdefault("provider" if env_id == "opencode" else "providers", {})
    if not isinstance(providers, dict) or providers.keys() & group.keys():
        raise ValueError("profile_provider_collision")
    for ident, entry in group.items():
        if env_id == "pi":
            providers[ident] = {"baseUrl": entry["endpoint"], "apiKey": "$" + entry["env_name"],
                                "api": "openai-completions", "models": [{"id": m, "name": m} for m in entry["models"]]}
        else:
            providers[ident] = {"npm": "@ai-sdk/openai-compatible", "name": ident,
                                "options": {"baseURL": entry["endpoint"], "apiKey": "{env:" + entry["env_name"] + "}"},
                                "models": {m: {"name": m} for m in entry["models"]}}
    return {filename: (json.dumps(native, indent=2, sort_keys=True) + "\n").encode()}


def admit_provider_names(settings: dict[str, Any], env_id: str, knobs: dict[str, Any]) -> None:
    allowed = knobs.get("passable_env_names", [])
    for entry in settings.get("providers", {}).get(env_id, {}).values():
        if allowed is not None and entry["env_name"] not in allowed:
            raise ValueError("profile_provider_variable_not_admitted")


def provider_selection(env_id: str, model: str | None, group: dict[str, Any]) -> tuple[str | None, str | None]:
    """Resolve a qualified model for a profile-owned provider, preserving native opaque names."""
    if not model:
        return None, model
    provider, sep, bare = model.partition("/")
    if sep and provider in group:
        if bare not in group[provider]["models"]:
            raise ValueError("profile_provider_model_unknown")
        return provider, bare
    if not sep and group:
        matches = [ident for ident, entry in group.items() if model in entry["models"]]
        if len(matches) > 1:
            raise ValueError("profile_provider_model_ambiguous")
        if matches:
            return matches[0], model
    return None, model


def _option(argv: list[str], names: tuple[str, ...]) -> str | None:
    value = None
    for index, arg in enumerate(argv):
        if arg == "--":
            break
        if arg in names:
            if index + 1 == len(argv):
                raise ValueError("environment_model_check_failed")
            value = argv[index + 1]
        elif any(arg.startswith(n+"=") for n in names):
            value = arg.split("=", 1)[1]
    return value


def _codex_catalogue(wire: Any, model: str) -> bool:
    reply = wire.rpc("initialize", {"clientInfo": {"name": "csk", "title": "CocoaSkills", "version": "1"}})
    if not reply.get("userAgent"):
        raise ValueError("environment_model_check_failed")
    wire.send({"method":"initialized", "params":{}})
    cursor = None
    seen: set[str] = set()
    for _ in range(16):
        params: dict[str, Any] = {"limit":100, "includeHidden":True}
        if cursor:
            params["cursor"] = cursor
        response = wire.rpc("model/list", params)
        data = response.get("data")
        if not isinstance(data, list) or len(data) > 1000:
            raise ValueError("environment_model_check_failed")
        if any(isinstance(row, dict) and row.get("model") == model for row in data):
            return True
        cursor = response.get("nextCursor")
        if cursor is None:
            return False
        if not isinstance(cursor, str) or not cursor or len(cursor) > 4096 or cursor in seen:
            raise ValueError("environment_model_check_failed")
        seen.add(cursor)
    raise ValueError("environment_model_check_failed")


def check_catalogue(env_id: str, argv: list[str], environ: dict[str, str], fragment: dict[str, Any]) -> bool:
    import os
    import selectors
    import signal
    import subprocess
    import time
    from .live_protocol import Wire

    model = _option(argv[1:], ("--model","-m"))
    args = {"opencode": ["models"], "pi":["--list-models"], "muse":["exec","--list-models"], "antigravity":["models"],
            "codex_cli":["app-server"]}.get(env_id)
    if not model or not args:
        return False
    if env_id == "pi":
        provider = _option(argv[1:], ("--provider",))
        if provider:
            model = provider + "/" + model
    if env_id == "antigravity":
        args = ["--gemini_dir", fragment["home"]["path"], *args]
    if env_id == "codex_cli":
        # Reuse only the native provider selector; user-supplied execution flags never enter a probe.
        setting = next((a for a in reversed(argv) if a.startswith("model_provider=")), None)
        if setting is not None:
            args = ["-c", setting, *args]
    try:
        proc = subprocess.Popen([argv[0], *args], env=environ, start_new_session=True, stdin=subprocess.PIPE if env_id == "codex_cli" else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            if env_id == "codex_cli":
                wire = Wire(proc)
                wire.timeout = 3
                valid = _codex_catalogue(wire, model)
            else:
                assert proc.stdout is not None
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    deadline = time.monotonic() + 30
                    data = bytearray()
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise ValueError("environment_model_check_failed")
                        chunk = os.read(proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        data.extend(chunk)
                        if len(data) > 1024**2:
                            raise ValueError("environment_model_check_failed")
                if proc.wait(timeout=max(0, deadline-time.monotonic())) != 0:
                    raise ValueError("environment_model_check_failed")
                rows = [line.split() for line in data.decode("utf-8").splitlines()]
                if env_id == "pi":
                    valid = any(len(row)==6 and row[0]!="provider" and model in (row[1],row[0]+"/"+row[1]) for row in rows)
                else:
                    valid = [model] in rows
        finally:
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
        if not valid:
            raise ValueError("environment_model_check_failed")
        return True
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as exc:
        raise ValueError("environment_model_check_failed") from exc
