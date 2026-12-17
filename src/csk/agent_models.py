"""Profile-owned model choices. Credential references stay inert during projection."""
from __future__ import annotations

from collections.abc import Mapping
import json
import re
import sys
import tomllib
from typing import Any
from urllib.parse import urlsplit

from . import model_backend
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
        base = tomllib.loads(seed.decode("utf-8")) if seed else {}
        existing = base.get("model_providers")
        if existing is not None and not isinstance(existing, dict):
            raise ValueError("profile_provider_collision")
        merged_providers: dict[str, Any] = dict(existing or {})
        if group.keys() & merged_providers.keys():
            raise ValueError("profile_provider_collision")
        for ident, entry in sorted(group.items()):
            merged_providers[ident] = {
                "name": ident,
                "base_url": entry["endpoint"],
                "env_key": entry["env_name"],
                "wire_api": "responses",
            }
        merged = dict(base)
        merged["model_providers"] = merged_providers
        from .agent_env_seeds import dumps_toml
        result = dumps_toml(merged).encode("utf-8")
        tomllib.loads(result.decode("utf-8"))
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


def _option(argv: list[str], names: tuple[str, ...], *, env_id: str | None = None) -> str | None:
    options, _ = model_backend.split_harness_options(env_id, argv)
    canonical = model_backend._canonical_env_id_or_none(env_id)
    skip_value_flags = (
        model_backend._HARNESS_VALUE_FLAGS.get(canonical, model_backend._DEFAULT_HARNESS_VALUE_FLAGS)
        - set(names)
    )
    optional_value_flags = model_backend._HARNESS_OPTIONAL_VALUE_FLAGS.get(canonical, frozenset())
    short_flags = tuple(n for n in names if len(n) == 2 and n.startswith("-") and not n.startswith("--"))
    value = None
    index = 0
    while index < len(options):
        arg = options[index]
        if arg in names:
            if index + 1 >= len(options):
                raise ValueError("environment_model_check_failed")
            value = options[index + 1]
            index += 2
        elif any(arg.startswith(n + "=") for n in names):
            value = arg.split("=", 1)[1]
            index += 1
        elif short_flags and len(arg) > 2 and not arg.startswith("--") and arg.startswith(short_flags):
            value = arg[2:]
            index += 1
        elif (
            canonical == "opencode"
            and "-m" in short_flags
            and (clustered := model_backend._opencode_clustered_model_parts(arg)) is not None
        ):
            _, has_eq, eq_val = clustered
            if has_eq:
                value = eq_val
                index += 1
            else:
                if index + 1 >= len(options):
                    raise ValueError("environment_model_check_failed")
                value = options[index + 1]
                index += 2
        elif arg in skip_value_flags:
            if arg in optional_value_flags and index + 1 < len(options) and options[index + 1].startswith("-"):
                index += 1
            else:
                index += 2
        elif canonical == "opencode" and model_backend._opencode_is_clustered_non_model_value_flag(arg):
            index += 2
        else:
            index += 1
    return value


def _codex_model_provider_setting(argv: list[str]) -> str | None:
    """Extract the last ``-c``/``--config`` ``model_provider=...`` setting before ``--``."""
    setting: str | None = None
    options, _ = model_backend.split_harness_options("codex_cli", argv)
    skip_value_flags = model_backend._CODEX_VALUE_FLAGS - {"-c", "--config"}
    index = 0
    while index < len(options):
        token = options[index]
        candidate: str | None = None
        if token in {"-c", "--config"}:
            if index + 1 < len(options):
                candidate = options[index + 1]
                index += 2
            else:
                index += 1
        elif token.startswith("--config="):
            candidate = token.partition("=")[2]
            index += 1
        elif len(token) > 2 and token.startswith("-c") and not token.startswith("--"):
            candidate = token[2:].lstrip("=")
            index += 1
        elif token in skip_value_flags:
            index += 2
        else:
            index += 1
        if candidate is not None:
            key, sep, _ = candidate.partition("=")
            if sep and key.strip().strip("\"'") == "model_provider":
                setting = candidate
    return setting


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


def _extract_codex_provider_name(argv: list[str], explicit_provider: str | None) -> str | None:
    if explicit_provider is not None:
        return explicit_provider
    setting = _codex_model_provider_setting(argv[1:])
    if setting is None:
        return None
    raw_val = setting.partition("=")[2].strip()
    if not raw_val:
        return None
    try:
        parsed = json.loads(raw_val)
    except ValueError:
        return raw_val.strip("\"'")
    return parsed if isinstance(parsed, str) else None


def _check_catalogue_offline(
    env_id: str,
    argv: list[str],
    *,
    provider: str | None = None,
    profile_data: Mapping[str, Any] | None = None,
) -> bool:
    """Strictly offline, zero-spawn, zero-network model validation for ``csk run --check``."""
    model = _option(argv[1:], ("--model", "-m"), env_id=env_id)
    if not model:
        return False
    if not _name(model, r"[a-zA-Z0-9][a-zA-Z0-9_./:@+\-]*"):
        raise ValueError("environment_model_check_failed")
    if env_id == "pi":
        pi_provider = _option(argv[1:], ("--provider",), env_id=env_id)
        if pi_provider is not None:
            if not _name(pi_provider, r"[A-Za-z0-9][a-zA-Z0-9_.-]*"):
                raise ValueError("environment_model_check_failed")
            if "/" not in model:
                model = pi_provider + "/" + model
    group: Mapping[str, Any] = {}
    if isinstance(profile_data, Mapping):
        providers_map = profile_data.get("providers", {})
        if isinstance(providers_map, Mapping):
            raw_group = providers_map.get(env_id, {})
            if isinstance(raw_group, Mapping):
                group = raw_group
    if not group:
        return False
    if env_id == "codex_cli":
        selected_provider = _extract_codex_provider_name(argv, provider)
        if selected_provider and selected_provider in group:
            declared = group[selected_provider].get("models", ())
            if model in declared:
                return True
            raise ValueError("environment_model_check_failed")
    prov, sep, bare = model.partition("/")
    if sep and prov in group:
        declared = group[prov].get("models", ())
        if bare in declared:
            return True
        raise ValueError("environment_model_check_failed")
    return False


def check_catalogue(
    env_id: str,
    argv: list[str],
    environ: dict[str, str],
    fragment: dict[str, Any],
    *,
    provider: str | None = None,
    offline: bool = False,
    profile_data: Mapping[str, Any] | None = None,
) -> bool:
    if offline or environ.get("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") == "1" or "CSK_GATEWAY_CAP" in environ:
        return _check_catalogue_offline(env_id, argv, provider=provider, profile_data=profile_data)
    import os
    import selectors
    import signal
    import subprocess
    import time
    from .live_protocol import Wire
    from .process_groups import signal_group

    model = _option(argv[1:], ("--model", "-m"), env_id=env_id)
    args = {"opencode": ["models"], "pi":["--list-models"], "muse":["exec","--list-models"], "antigravity":["models"],
            "codex_cli":["app-server"]}.get(env_id)
    if not model or not args:
        return False
    if env_id == "pi":
        pi_provider = _option(argv[1:], ("--provider",), env_id=env_id)
        if pi_provider:
            model = pi_provider + "/" + model
    if env_id == "antigravity":
        args = ["--gemini_dir", fragment["home"]["path"], *args]
    if env_id == "codex_cli":
        # Reuse only the native provider selector parsed from -c/--config before `--`.
        if provider is not None:
            args = ["-c", "model_provider=" + json.dumps(provider), *args]
        else:
            setting = _codex_model_provider_setting(argv[1:])
            if setting is not None:
                args = ["-c", setting, *args]
    try:
        proc = subprocess.Popen([argv[0], *args], env=environ, start_new_session=True, stdin=subprocess.PIPE if env_id == "codex_cli" else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            if env_id == "codex_cli":
                wire = Wire(proc)
                wire.timeout = 15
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
                # The probe may exit between poll() and the signal; macOS then answers EPERM.
                if sys.platform != "win32":
                    signal_group(proc.pid, signal.SIGTERM, proc)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    if sys.platform != "win32":
                        signal_group(proc.pid, signal.SIGKILL, proc)
                    else:
                        proc.kill()
                    proc.wait()
        if not valid:
            raise ValueError("environment_model_check_failed")
        return True
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as exc:
        raise ValueError("environment_model_check_failed") from exc
