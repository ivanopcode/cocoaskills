"""Released and user-modified project fragments under the trust-gated hook, in real shells."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from csk import env_files, hook_trust, shell_hook_reader, shell_init

TEMPLATES = Path(__file__).parent / "fixtures" / "released-env-templates"
POSIX_TEMPLATES = sorted(TEMPLATES.glob("env.sh.*"))
POWERSHELL_TEMPLATES = sorted(TEMPLATES.glob("env.ps1.*"))
_GUARD_SECONDS = 120
_BASE_PATH = "/usr/bin:/bin"
MODES = ("A-unapproved", "A-approved", "B-approved", "B-unapproved")

# The reference is what the 0.24.1 hooks did: dot-source the selected file by
# the path the upward search produced, inside the activation function.
_POSIX_DRIVER = r'''
saved_path="$PATH"
reset() { PATH="$saved_path"; export PATH; unset CSK_ACTIVE_ENV CSK_OLD_PATH CSK_PROJECT_ROOT CSK_EXTRA _csk_warned_keys; }
report() { printf '%s|%s|%s|%s\n' "$1" "${CSK_PROJECT_ROOT-unset}" "$PATH" "${CSK_EXTRA-unset}"; }
reference() { local env_file="$PWD/.agents/env.sh"; CSK_OLD_PATH="$PATH"; export CSK_OLD_PATH; CSK_ACTIVE_ENV="$env_file"; export CSK_ACTIVE_ENV; . "$env_file"; }
cd "$PROJECT"
printf 'MODE reference\n' >&2; reset; reference; report reference
for mode in A-unapproved A-approved B-approved B-unapproved; do
  printf 'MODE %s\n' "$mode" >&2
  reset
  case $mode in *-approved) CSK_CONFIG=$HOME_OK/config.json ;; *) CSK_CONFIG=$HOME_NONE/config.json ;; esac
  export CSK_CONFIG
  case $mode in A-*) . "$HOOK_A" ;; *) . "$HOOK_B" ;; esac
  report "$mode"
done
'''
_POWERSHELL_DRIVER = r'''
$env:PATH = $env:CSK_TEST_PATH
$saved = $env:PATH
function Reset-Probe {
  $env:PATH = $saved
  foreach ($n in 'CSK_ACTIVE_ENV', 'CSK_OLD_PATH', 'CSK_PROJECT_ROOT', 'CSK_EXTRA') { Remove-Item "Env:\$n" -ErrorAction SilentlyContinue }
  $global:CskHookWarnedPaths = $null
}
function Write-Probe($mode) {
  $root = if ($env:CSK_PROJECT_ROOT) { $env:CSK_PROJECT_ROOT } else { 'unset' }
  $extra = if ($env:CSK_EXTRA) { $env:CSK_EXTRA } else { 'unset' }
  Write-Output "$mode|$root|$($env:PATH)|$extra"
}
function Invoke-Reference {
  $dir = Get-Location
  $envFile = Join-Path $dir ".agents/env.ps1"
  $env:CSK_OLD_PATH = $env:PATH
  . $envFile
  $env:CSK_ACTIVE_ENV = $envFile
}
Set-Location -LiteralPath $env:PROJECT
[Console]::Error.WriteLine('MODE reference'); Reset-Probe; Invoke-Reference; Write-Probe reference
foreach ($mode in 'A-unapproved', 'A-approved', 'B-approved', 'B-unapproved') {
  [Console]::Error.WriteLine("MODE $mode")
  Reset-Probe
  $managerHome = if ($mode -like '*-approved') { $env:HOME_OK } else { $env:HOME_NONE }
  $env:CSK_CONFIG = Join-Path $managerHome 'config.json'
  if ($mode -like 'A-*') { . $env:HOOK_A } else { . $env:HOOK_B }
  Write-Probe $mode
}
'''


def _executable(shell: str) -> str:
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    return executable


def _activate(shell: str, tmp_path: Path, data: bytes):
    """Activate one fragment under the 0.24.1 reference and every hook mode.

    The project is entered through a symlinked parent so logical and physical
    spellings differ, and its name contains a space.
    """
    executable = _executable(shell)
    name = "env.ps1" if shell == "pwsh" else "env.sh"
    real = tmp_path / "real"
    project = real / "proj y"
    agents = project / ".agents"
    (agents / "bin").mkdir(parents=True)
    (agents / name).write_bytes(data)
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    logical = tmp_path / "link" / "proj y"
    home_ok, home_none = tmp_path / "home-ok", tmp_path / "home-none"
    home_none.mkdir(mode=0o700)
    assert hook_trust.mutate(home_ok, logical / ".agents" / name, revoke=False) is not None
    fmt = "powershell" if shell == "pwsh" else shell
    suffix = ".ps1" if shell == "pwsh" else ".sh"
    hooks = {}
    for revision in ("A-warning", "B-enforcing"):
        hooks[revision] = tmp_path / f"hook-{revision}{suffix}"
        hooks[revision].write_text(shell_init.shell_init(fmt, include_global=False, revision=revision), encoding="utf-8")
    environment = dict(
        os.environ, PROJECT=str(logical), HOME_OK=str(home_ok), HOME_NONE=str(home_none),
        HOOK_A=str(hooks["A-warning"]), HOOK_B=str(hooks["B-enforcing"]), PATH=_BASE_PATH, CSK_TEST_PATH=_BASE_PATH,
        POWERSHELL_TELEMETRY_OPTOUT="1",
    )
    if shell == "pwsh":
        driver = tmp_path / "driver.ps1"
        driver.write_text(_POWERSHELL_DRIVER, encoding="utf-8")
        argv = [executable, "-NoProfile", "-NonInteractive", "-File", str(driver)]
    elif shell == "zsh":
        argv = [executable, "-dfc", _POSIX_DRIVER]
    else:
        argv = [executable, "--noprofile", "--norc", "-c", _POSIX_DRIVER]
    result = subprocess.run(argv, env=environment, cwd=tmp_path, capture_output=True, timeout=_GUARD_SECONDS)
    # Decode without universal newlines: a CRLF fragment leaves a CR in values.
    stdout, stderr = result.stdout.decode(), result.stderr.decode()
    assert result.returncode == 0, stderr
    states = {}
    for line in stdout.rstrip("\n").split("\n"):
        mode, root, path, extra = line.split("|")
        states[mode] = (root, path, extra)
    notices = {}
    for chunk in stderr.split("MODE ")[1:]:
        mode, _, rest = chunk.partition("\n")
        notices[mode] = rest
    assert set(states) == set(notices) == {"reference", *MODES}, (stdout, stderr)
    return states, notices, logical, project


def _expected(kind: str, root: Path) -> tuple[str, str, str]:
    if kind == "root-prepend":
        return str(root), f"{root}/.agents/bin:{_BASE_PATH}", "unset"
    if kind == "root-append":
        return str(root), f"{_BASE_PATH}:{root}/.agents/bin", "unset"
    if kind == "root-prepend-windows":
        return str(root), f"{root}\\.agents\\bin;{_BASE_PATH}", "unset"
    if kind == "root-append-windows":
        return str(root), f"{_BASE_PATH};{root}\\.agents\\bin", "unset"
    if kind == "ps-root-append":
        return str(root), f"{_BASE_PATH}:{root}/.agents/bin", "unset"
    raise AssertionError(kind)


_KINDS = {
    "env.sh.v0.1.0-v0.6.0": "root-prepend",
    "env.sh.v0.8.0-v0.18.3": "root-prepend",
    "env.sh.v0.19.0-v0.25.0": "root-append",
    "env.ps1.v0.1.0-v0.18.3": "root-prepend-windows",
    "env.ps1.v0.19.0-v0.24.1": "root-append-windows",
    "env.ps1.v0.25.0": "ps-root-append",
}


# Every released template (LF and CRLF) activates under revision A with exactly
# the CSK_PROJECT_ROOT and PATH the 0.24.1 hook produced, approved or not, and
# warns once only while unapproved. Revision B applies an approved template with
# the root and PATH its release intended and never activates an unapproved one.
# Limit: the CRLF env.sh references fail in bash and zsh on this host exactly as
# 0.24.1 did; Git Bash on Windows is not exercised here.
@pytest.mark.skipif(os.name == "nt", reason="the expected roots and PATH use POSIX paths; Windows is not exercised here")
@pytest.mark.parametrize("newline", ["LF", "CRLF"])
@pytest.mark.parametrize(("shell", "fixture"), [
    *[(shell, fixture) for shell in ("bash", "zsh") for fixture in POSIX_TEMPLATES],
    *[("pwsh", fixture) for fixture in POWERSHELL_TEMPLATES],
], ids=lambda value: value.name if isinstance(value, Path) else value)
def test_released_template_activates_like_0241(tmp_path, shell, fixture, newline):
    data = fixture.read_bytes()
    if newline == "CRLF":
        data = data.replace(b"\n", b"\r\n")
    states, notices, logical, _ = _activate(shell, tmp_path, data)
    expected = _expected(_KINDS[fixture.name], logical)
    reference = states["reference"]
    if shell == "pwsh" or newline == "LF":
        if shell == "zsh" and fixture.name == "env.sh.v0.1.0-v0.6.0":
            # That template read BASH_SOURCE only; zsh resolved the parent of the
            # working directory. Revision A keeps that, revision B does not.
            assert reference[0] == str(logical.parent)
        else:
            assert reference == expected
    else:
        assert reference[0] != str(logical)
    assert states["A-unapproved"] == reference and states["A-approved"] == reference
    assert states["B-approved"] == expected
    assert states["B-unapproved"] == ("unset", _BASE_PATH, "unset")
    for mode in MODES:
        count = notices[mode].count("shell_hook_env_unapproved")
        assert count == (1 if mode.endswith("unapproved") else 0), (mode, notices[mode])


_POSIX_CUSTOM = {
    "appended": None,
    "self-located": (
        b'if [ -n "${BASH_SOURCE:-}" ]; then _here="${BASH_SOURCE[0]}"; else _here="${(%):-%N}"; fi\n'
        b'CSK_PROJECT_ROOT="$(cd "${_here%/*}/.." && pwd)"; export CSK_PROJECT_ROOT\n'
        b'export CSK_EXTRA="$CSK_PROJECT_ROOT/custom"\nunset _here\n'
    ),
}
_POWERSHELL_CUSTOM = {
    "appended": None,
    "self-located": (
        b"$env:CSK_PROJECT_ROOT = Split-Path -Parent $PSScriptRoot\n"
        b"$env:CSK_EXTRA = Join-Path $env:CSK_PROJECT_ROOT 'custom'\n"
    ),
}


# A user-modified fragment (a released template with an appended line, or a
# fragment that finds itself through shell metadata) computes the same root,
# PATH and derived variables as under 0.24.1 in revision A, approved or not.
@pytest.mark.skipif(os.name == "nt", reason="the expected roots and PATH use POSIX paths; Windows is not exercised here")
@pytest.mark.parametrize("variant", ["appended", "self-located"])
@pytest.mark.parametrize("shell", ["bash", "zsh", "pwsh"])
def test_user_modified_fragment_activates_like_0241(tmp_path, shell, variant):
    if shell == "pwsh":
        custom = _POWERSHELL_CUSTOM[variant] or (
            (TEMPLATES / "env.ps1.v0.19.0-v0.24.1").read_bytes()
            + b"$env:CSK_EXTRA = Join-Path $CskProjectRoot 'custom'\n")
    else:
        custom = _POSIX_CUSTOM[variant] or (
            (TEMPLATES / "env.sh.v0.19.0-v0.25.0").read_bytes() + b'export CSK_EXTRA="$CSK_PROJECT_ROOT/custom"\n')
    states, notices, logical, _ = _activate(shell, tmp_path, custom)
    assert states["reference"][0] == str(logical)
    assert states["reference"][2] == str(logical / "custom")
    assert states["A-unapproved"] == states["reference"] == states["A-approved"]
    assert states["B-unapproved"] == ("unset", _BASE_PATH, "unset")
    assert notices["A-unapproved"].count("shell_hook_env_unapproved") == 1
    assert "shell_hook_env_" not in notices["A-approved"]


# The fixtures are the bytes write_env_files emits today for the current
# release, and the B table names every released LF and CRLF digest.
def test_template_table_covers_released_fixtures(tmp_path):
    env_files.write_env_files(tmp_path)
    # Windows text mode writes the CRLF form, whose digest the table also holds.
    emitted = {name: (tmp_path / ".agents" / name).read_bytes().replace(b"\r\n", b"\n") for name in ("env.sh", "env.ps1")}
    assert emitted["env.sh"] == (TEMPLATES / "env.sh.v0.19.0-v0.25.0").read_bytes()
    assert emitted["env.ps1"] == (TEMPLATES / "env.ps1.v0.25.0").read_bytes()
    for shell, fixtures in (("posix", POSIX_TEMPLATES), ("powershell", POWERSHELL_TEMPLATES)):
        table = shell_hook_reader._TEMPLATES[shell]
        digests = set()
        for fixture in fixtures:
            data = fixture.read_bytes()
            digests |= {hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b"\n", b"\r\n")).hexdigest()}
        assert set(table) == digests
