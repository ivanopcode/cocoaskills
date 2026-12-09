"""Pinned environment vectors at the csk CLI, independent of the release qualification suite."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import tomllib
import zipfile
from collections import Counter

import pytest

from csk import cli
from csk.agent_env_validation import _contracts

FIXTURES = Path(__file__).parent / "fixtures" / "agent_vectors"
PIN = json.loads((FIXTURES / "PIN.json").read_text())


def load_vectors():
    src = FIXTURES / "corpus.zip"
    assert hashlib.sha256(src.read_bytes()).hexdigest() == PIN["sha256"]
    with zipfile.ZipFile(src) as z:
        assert sorted(z.namelist()) == sorted(PIN["entries"])
        raw = {p: z.read(p) for p in z.namelist()}
    assert all(hashlib.sha256(v).hexdigest() == PIN["entries"][k] for k, v in raw.items())
    return raw


def schema_cases(family, raw, schemas):
    def schema_name(name):
        clean = name.removeprefix("schemas/")
        if not clean.endswith(".schema.json"):
            clean += ".schema.json"
        for candidate in (clean, family + "/" + clean, family + "-v1/" + clean, "v1/" + clean):
            if candidate in schemas:
                return candidate
        candidates = [k for k in schemas if k.endswith("/" + clean)]
        if len(candidates) == 1:
            return candidates[0]
        raise AssertionError(f"Unresolved schema {family}/{name}")

    def contents(path):
        return json.loads(raw[family + "/" + path])

    def blob(data):
        return json.dumps(data, ensure_ascii=True).encode()

    names = (p for p in raw if p.startswith(family + "/") and p.endswith(("schema-cases.json", "index.json")))
    for name in names:
        rows = json.loads(raw[name])
        for row in (rows if isinstance(rows, list) else []):
            if not isinstance(row, dict) or not {"schema", "valid"} <= row.keys():
                continue
            instance = row.get("instance", row.get("document"))
            if isinstance(instance, str):
                path = str(PurePosixPath(name).parent / instance)
                if path not in raw and family == "v1":
                    continue  # The index spans the entire manager spec.
                value = raw[path]
            else:
                value = blob(instance)
            yield schema_name(row["schema"]), row.get("name", row.get("id", row.get("instance"))), value, row["valid"]
    if family == "workspace-trust-v1":
        for row in contents("schema-cases.json"):
            yield schema_name("workspace-trust-record-v1"), row["name"], blob(row["instance"]), row["expected"] is None
    elif family == "provisioning-origin-v1":
        for row in contents("schema-cases.json"):
            if isinstance(row.get("valid"), bool):
                yield schema_name("provisioning-origin-v1"), row["name"], blob(row["record"]), row["valid"]
    elif family == "antigravity-managed-home-v1":
        for row in contents("cases.json")["cases"]:
            if row.get("expect") in {"valid", "invalid"}:
                yield schema_name(row["schema"]), row["id"], blob(row["document"]), row["expect"] == "valid"
    elif family == "home-leases-v1":
        for row in contents("schema-cases.json")["pairs"]:
            for key, valid in (("positive", True), ("negative", False)):
                yield schema_name(row["schema"]), row["name"] + "-" + key, (row[key].encode() if key in row else bytes.fromhex(row[key + "_hex"])), valid
    elif family == "machine-claude-env-v1":
        mapping = {"declaration": "claude-env", "projection": "projection", "configuration": "manager-config-v9",
                   "launcher": "launcher-config-v3"}
        for row in contents("cases.json") + contents("containing-cases.json"):
            if row["entry"] in mapping:
                yield schema_name(mapping[row["entry"]]), row["id"], row["input_json"].encode(), row["schema_valid"] and row.get("want", "accept") == "accept"
    elif family == "local-setup-token-v1":
        for row in contents("cases.json")["cases"]:
            if row["kind"] == "schema":
                yield schema_name(row["schema"]), row["name"], blob(row["input"]), row["diagnostic"] is None


# The pinned bytes, exact refusal and accepted neighboring cases are checked separately.
def test_environment_wire_vectors(tmp_path, capsys):
    raw = load_vectors()
    root = Path(__file__).resolve().parents[1]
    wire = root / "src/csk/agent_schemas/environment-wire.zip"
    assert hashlib.sha256(wire.read_bytes()).hexdigest() == PIN["wire_sha256"]
    schemas = _contracts()[0]
    f = tmp_path / "document.json"
    coverage = {}
    mismatches = []
    for family in PIN["families"]:
        counts = Counter()
        for schema, ident, data, valid in schema_cases(family, raw, schemas):
            f.write_bytes(data)
            code = cli.main(["env", "validate", schema, str(f)])
            out = capsys.readouterr()
            if code != (0 if valid else cli.EXIT_POLICY) or (not valid and "environment_document_invalid" not in out.err):
                mismatches.append((family, ident, schema, valid, code, out.err[:130]))
            counts["accept" if valid else "refuse"] += 1
        coverage[family] = dict(counts)
    if os.environ.get("CSK_VECTOR_REPORT"):
        Path(os.environ["CSK_VECTOR_REPORT"]).write_text(json.dumps({"wire": coverage, "mismatches": mismatches}, indent=2))
    assert not mismatches, mismatches[:15]


# Each accepted Codex layer must name the file that its -p option actually loads.
def test_codex_mcp_layer_matches_its_managed_file(tmp_path, capsys):
    from csk.agent_env_adapters import mcp_file

    with zipfile.ZipFile(FIXTURES / "corpus.zip") as archive:
        fragment = json.loads(archive.read(
            "v1/schema-cases/launch-env-fragment-v3/valid-codex_cli.json"
        ))
    section = fragment["mcp"]
    legacy_channel = section["channels"][0]
    legacy_path = section["path"]
    filename, _, local_channel = mcp_file("codex_cli", {})
    home = PurePosixPath(fragment["env"]["CODEX_HOME"])
    local_path = str(home / filename)
    source = tmp_path / "fragment.json"
    argv = ["env", "validate", "v1/launch-env-fragment-v3.schema.json", str(source)]

    for channel, path, valid in [
        (legacy_channel, legacy_path, True),
        (local_channel, local_path, True),
        (local_channel, legacy_path, False),
        (legacy_channel, local_path, False),
        (local_channel, str(home.parent / filename), False),
    ]:
        section.update(channels=[channel], path=path)
        before = json.dumps(fragment).encode()
        source.write_bytes(before)
        assert cli.main(argv) == (0 if valid else cli.EXIT_POLICY)
        stderr = capsys.readouterr().err
        if not valid:
            assert "environment_document_invalid" in stderr
        assert source.read_bytes() == before


# These original seed-C provisioning inputs exercise install + resolve, validate decoded TOML,
# verify absence of partial publication on parse failure, and preserve the native source.
def test_seed_vectors_at_entry_point(tmp_path, monkeypatch, capsys):
    if os.name != "posix":
        pytest.skip("Managed homes currently require POSIX")
    raw = load_vectors()
    rows = json.loads(raw["codex-seed-c-v1/cases.json"])["cases"]
    for index, row in enumerate(rows):
        if row["operation"] != "provision" or row["revision"] != "C":
            continue
        base = tmp_path / str(index)
        base.mkdir(mode=0o700)
        native = base / ".codex"
        native.mkdir(mode=0o700)
        config_path = base / ".cocoaskills/config.json"
        monkeypatch.setenv("CSK_CONFIG", str(config_path))
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(base / "organization.json"))
        monkeypatch.setenv("HOME", str(base))
        monkeypatch.chdir(base)
        package = base / "role"
        package.mkdir()
        (package / "agent-context.json").write_text('{"name":"role","schema_version":1,"version":"1.0.0"}')
        raw_seed = row["config"]
        if raw_seed is not None:
            (native / "config.toml").write_text(raw_seed)
        assert cli.main(["profile", "install", str(package)]) == 0
        result = cli.main(["env", "resolve", "codex_cli", "--profile", "role", "--repair"])
        output = capsys.readouterr()
        home = config_path.parent / "environments/homes/role/codex_cli"
        expected = row["expected"]
        if expected["diagnostic"] == "environment_seed_unreadable":
            assert result != 0 and expected["diagnostic"] in output.err and not home.exists(), row["name"]
        else:
            assert result == 0, (row["name"], output.err)
            marker = json.loads((home / ".agent-environment.json").read_bytes())
            assert marker["codex_seed_record"] == expected["record"]
            seed = (home / "config.toml").read_bytes()
            assert tomllib.loads(seed.decode()) == tomllib.loads(expected["seed_config"])
            if expected["diagnostic"]:
                assert expected["diagnostic"] in output.err and all(n in output.err for n in expected["names"])
            else:
                assert "mcp_native_servers_" not in output.err
            assert cli.main(["env","status","codex_cli","--profile","role","--json"]) == 0
            status, = json.loads(capsys.readouterr().out)
            assert status["current"] and status["codex_seed"]["shipped_revision"] == "C"
            assert status["codex_seed"]["diagnostic"] == expected["diagnostic"]
            assert status["codex_seed"]["native_mcp_servers"] == expected["names"]
            # A second independent home must receive identical transformed bytes.
            assert cli.main(["profile","install",str(package),"--as","sibling"]) == 0
            assert cli.main(["env","resolve","codex_cli","--profile","sibling","--repair"]) == 0
            assert (home.parent.parent/"sibling/codex_cli/config.toml").read_bytes() == seed
            capsys.readouterr()
        if raw_seed is not None:
            assert (native / "config.toml").read_text() == raw_seed


# Actual fake Muse executions capture the specified argv for both permissions and launch forms.
def test_native_muse_argv_vectors(tmp_path, monkeypatch):
    import subprocess
    import sys
    if os.name != "posix":
        pytest.skip("Managed homes currently require POSIX")
    raw = load_vectors()
    contract = json.loads(raw["environments-muse-launch-argv/vectors.json"])
    operator = tmp_path / "operator"
    operator.mkdir(mode=0o700)
    root = operator / ".cocoaskills"
    monkeypatch.setenv("HOME", str(operator))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(operator / "organization.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator / ".config"))
    project = tmp_path / "project"
    project.mkdir(mode=0o700)
    monkeypatch.chdir(project)
    binary = tmp_path / "bin"
    binary.mkdir(mode=0o700)
    exe = binary / "muse"
    exe.write_text("#!" + sys.executable + "\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n")
    exe.chmod(0o700)
    monkeypatch.setenv("PATH", str(binary) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    for role, active in (("has-root", True), ("empty", False)):
        package = tmp_path / role
        package.mkdir()
        manifest = {"name": role, "version": "1.0.0", "schema_version": 1}
        if active:
            (package / "context").mkdir()
            (package / "context" / "role.md").write_text("Fixture role.\n")
            manifest["context"] = {"modules": [{"path": "role.md"}]}
        (package / "agent-context.json").write_text(json.dumps(manifest))
        assert cli.main(["profile", "install", str(package)]) == 0
    assert cli.main(["env", "config", "set", "isolation", '{"has-root":{"muse":"isolated"},"empty":{"muse":"isolated"}}']) == 0
    for case in contract["cases"]:
        role = "has-root" if case["input"]["root_context_target_materialized"] else "empty"
        form = case["input"]["launch_form"]
        from itertools import product
        axes = contract["matrix"]
        for permission, prompt_on, mcp_on in product(axes["permissions"], axes["system_prompt_opt_in"], axes["mcp_opt_in"]):
            argv = [sys.executable, "-m", "csk", "run", "muse", "--profile", role,
                    "--permissions", permission, "--system-prompt" if prompt_on else "--no-system-prompt",
                    "--mcp" if mcp_on else "--no-mcp", "--", *(["exec"] if form == "exec" else [])]
            completed = subprocess.run(argv, capture_output=True, check=False, timeout=20)
            assert completed.returncode == 0, (case["name"], completed.stderr)
            actual = json.loads(completed.stdout)
            permitted = case["expected"]["exclusion_argv"]
            if permitted:
                assert any(actual[i:i+len(permitted)] == permitted for i in range(len(actual))), (case["name"], actual)
            for plant in case["forbidden_observations"]:
                forbidden = plant["exclusion_argv"]
                if forbidden:
                    assert not any(actual[i:i+len(forbidden)] == forbidden for i in range(len(actual))), (case["name"], actual)


# An invalid preserve request refuses before looking up a profile, creating a home or emitting a fragment.
def test_preserve_without_repair_vector(tmp_path, monkeypatch, capsys):
    raw = load_vectors()
    cases = json.loads(raw["environments-repair-preserve-lock/vectors.json"])["cases"]
    case = next(entry for entry in cases if entry["name"] == "preserve-lock-without-repair-usage")
    cfg = tmp_path / "missing" / "config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg))
    assert cli.main(case["argv"]) == 2
    result = capsys.readouterr()
    expected = case["expected"]["diagnostic"] if os.name == "posix" else "environment_platform_unsupported"
    assert not cfg.parent.exists() and result.out == "" and expected in result.err


# Original context packages exercise detector admission, both excluded decoys and rejected material.
def test_context_detector_admission_vectors(tmp_path, monkeypatch, capsys):
    if os.name != "posix":
        pytest.skip("Profile installation currently requires POSIX")
    raw = load_vectors()
    contract = json.loads(raw["v1/vectors/context-detectors.json"])
    for idx, case in enumerate(contract["cases"]):
        if case["package_kind"] != "context" or case["waivers"]:
            continue
        base = tmp_path / str(idx)
        src = base / "role"
        src.mkdir(parents=True)
        monkeypatch.setenv("CSK_CONFIG", str(base / "manager" / "config.json"))
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(base / "system.json"))
        for rel, payload in case["files"].items():
            candidate = src / rel
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_bytes(payload.encode())
        status = cli.main(["profile", "install", str(src)])
        result = capsys.readouterr()
        if case["expected"]["installs"]:
            assert status == 0, (case["name"], result.err)
        else:
            assert status != 0 and "profile_audit_blocked" in result.err and "context-secret-material" in result.err, case["name"]
            assert not (base / "manager/environments/profiles").exists()
