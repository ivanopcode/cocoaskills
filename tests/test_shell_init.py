from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from csk import env_files, shell_init

# BUG-260923-321yai: these timeouts only turn a hung hook into a failure; they
# are not a performance budget. A cold Git-bash start on a loaded
# windows-latest runner took more than 5 s (the same test then ran in about
# 0.3 s once bash was warm), which failed the activation test with
# TimeoutExpired before a single hook assertion ran. A hook that really hangs
# (the non-absolute PWD loop, re-entrant sourcing) never returns, so it still
# fails here, just later.
_SHELL_HANG_GUARD_SECONDS = 120


def _posix_shell_command(executable: str, script: str) -> list[str]:
    if Path(executable).name == "zsh":
        return [executable, "-dfc", script]
    return [executable, "--noprofile", "--norc", "-c", script]


@pytest.mark.parametrize(
    ("environment", "platform_name", "expected"),
    [
        ({"SHELL": "/bin/zsh"}, "posix", "zsh"),
        ({"SHELL": "/usr/local/bin/bash"}, "posix", "bash"),
        ({"SHELL": r"C:\Program Files\Git\bin\bash.exe"}, "windows", "bash"),
        ({}, "windows", "powershell"),
        ({"PSModulePath": "modules"}, "posix", "powershell"),
        ({}, "posix", "bash"),
    ],
)
def test_detect_shell_is_cross_platform(
    environment: dict[str, str],
    platform_name: str,
    expected: str,
) -> None:
    assert shell_init.detect_shell(env=environment, platform_name=platform_name) == expected


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_posix_hook_activates_and_restores_project_env(tmp_path: Path, shell: str) -> None:
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    project = tmp_path / "project"
    nested = project / "nested"
    outside = tmp_path / "outside"
    nested.mkdir(parents=True)
    outside.mkdir()
    env_files.write_env_files(project)

    hook_path = tmp_path / "hook.sh"
    hook_path.write_text(shell_init.shell_init(shell, include_global=False), encoding="utf-8")
    script = r'''
original_path="$PATH"
cd "$NESTED"
expected_root="$(cd .. && pwd)"
. "$HOOK_PATH"
printf 'expected=%s\n' "$expected_root"
printf 'active=%s\n' "$CSK_PROJECT_ROOT"
case ":$PATH:" in
  *":$CSK_PROJECT_ROOT/.agents/bin:"*) printf 'project-bin=present\n' ;;
  *) printf 'project-bin=missing\n' ;;
esac
cd "$OUTSIDE"
_csk_auto_env
if [ "$PATH" = "$original_path" ]; then
  printf 'path=restored\n'
else
  printf 'path=changed\n'
fi
printf 'left=%s\n' "${CSK_ACTIVE_ENV-unset}"
'''
    completed = subprocess.run(
        _posix_shell_command(executable, script),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={
            **os.environ,
            "HOOK_PATH": str(hook_path),
            "NESTED": str(nested),
            "OUTSIDE": str(outside),
            "SHELL": executable,
        },
    )

    assert completed.returncode == 0, completed.stderr
    output = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
    assert output["active"] == output["expected"]
    assert "project-bin=present" in completed.stdout
    assert "path=restored" in completed.stdout
    assert "left=unset" in completed.stdout


@pytest.mark.parametrize("shell", ["bash", "zsh"])
@pytest.mark.parametrize("broken_pwd", ["", ".", "relative/path"])
def test_posix_hook_rejects_non_absolute_pwd_without_hanging(tmp_path: Path, shell: str, broken_pwd: str) -> None:
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    hook_path = tmp_path / "hook.sh"
    hook_path.write_text(shell_init.shell_init(shell, include_global=False), encoding="utf-8")
    script = r'''
PWD="$BROKEN_PWD"
export PWD
. "$HOOK_PATH"
printf 'completed\n'
'''
    completed = subprocess.run(
        _posix_shell_command(executable, script),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={
            **os.environ,
            "BROKEN_PWD": broken_pwd,
            "HOOK_PATH": str(hook_path),
            "SHELL": executable,
        },
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "completed\n"


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_posix_hook_sources_global_env_without_external_dirname(tmp_path: Path, shell: str) -> None:
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    csk_home = tmp_path / "csk-home"
    env_files.write_global_env_files(csk_home)
    hook_path = tmp_path / "hook.sh"
    hook = shell_init.shell_init(shell)
    hook_path.write_text(hook, encoding="utf-8")
    completed = subprocess.run(
        _posix_shell_command(executable, '. "$HOOK_PATH"; printf "global=%s\\n" "$CSK_GLOBAL_ROOT"'),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={
            **os.environ,
            "CSK_CONFIG": str(csk_home / "config.json"),
            "HOOK_PATH": str(hook_path),
            "SHELL": executable,
        },
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == f"global={csk_home / 'global'}\n"
    assert "dirname" not in hook


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_posix_hook_can_disable_project_filesystem_scan(tmp_path: Path, shell: str) -> None:
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    project = tmp_path / "project"
    project.mkdir()
    env_files.write_env_files(project)
    csk_home = tmp_path / "csk-home"
    env_files.write_global_env_files(csk_home)
    hook_path = tmp_path / "hook.sh"
    hook_path.write_text(shell_init.shell_init(shell), encoding="utf-8")
    completed = subprocess.run(
        _posix_shell_command(
            executable,
            'cd "$PROJECT"; . "$HOOK_PATH"; '
            'printf "project=%s global=%s\\n" "${CSK_ACTIVE_ENV-unset}" "$CSK_GLOBAL_ROOT"',
        ),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={
            **os.environ,
            "CSK_AUTO_ENV": "0",
            "CSK_CONFIG": str(csk_home / "config.json"),
            "HOOK_PATH": str(hook_path),
            "PROJECT": str(project),
            "SHELL": executable,
        },
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == f"project=unset global={csk_home / 'global'}\n"


def test_bash_hook_does_not_duplicate_prompt_command_when_sourced_twice(tmp_path: Path) -> None:
    executable = shutil.which("bash")
    if executable is None:
        pytest.skip("bash is unavailable")
    hook_path = tmp_path / "hook.sh"
    hook_path.write_text(shell_init.shell_init("bash", include_global=False), encoding="utf-8")
    completed = subprocess.run(
        _posix_shell_command(
            executable,
            'PROMPT_COMMAND="existing"; . "$HOOK_PATH"; . "$HOOK_PATH"; printf "%s\\n" "$PROMPT_COMMAND"',
        ),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={**os.environ, "HOOK_PATH": str(hook_path), "SHELL": executable},
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "_csk_auto_env;existing\n"


def test_zsh_hook_does_not_reenter_while_sourcing_project_env(tmp_path: Path) -> None:
    executable = shutil.which("zsh")
    if executable is None:
        pytest.skip("zsh is unavailable")
    project = tmp_path / "project"
    nested = project / "nested"
    agents_dir = project / ".agents"
    nested.mkdir(parents=True)
    agents_dir.mkdir()
    (agents_dir / "env.sh").write_text(
        'CSK_SOURCE_COUNT=$(( ${CSK_SOURCE_COUNT:-0} + 1 ))\n'
        'if [ "$CSK_SOURCE_COUNT" -gt 3 ]; then return 0; fi\n'
        "_csk_auto_env\n",
        encoding="utf-8",
    )
    hook_path = tmp_path / "hook.sh"
    hook_path.write_text(shell_init.shell_init("zsh", include_global=False), encoding="utf-8")

    completed = subprocess.run(
        _posix_shell_command(
            executable,
            'cd "$NESTED"; . "$HOOK_PATH"; printf "sources=%s\\n" "$CSK_SOURCE_COUNT"',
        ),
        check=False,
        capture_output=True,
        text=True,
        timeout=_SHELL_HANG_GUARD_SECONDS,
        env={
            **os.environ,
            "HOOK_PATH": str(hook_path),
            "NESTED": str(nested),
            "SHELL": executable,
        },
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "sources=1\n"


def test_powershell_hook_installs_idempotent_prompt_wrapper() -> None:
    hook = shell_init.shell_init("powershell", include_global=False)
    assert "function global:prompt" in hook
    assert "CskPromptWrapped" in hook
    assert "CskOriginalPrompt" in hook
    assert 'CSK_AUTO_ENV -eq "0"' in hook
    assert hook.count("Invoke-CskAutoEnv") >= 3


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell prompt integration runs on Windows")
def test_powershell_hook_activates_and_restores_on_every_prompt(tmp_path: Path) -> None:
    executable = shutil.which("pwsh") or shutil.which("powershell")
    if executable is None:
        pytest.skip("PowerShell is unavailable")
    project = tmp_path / "project"
    nested = project / "nested"
    outside = tmp_path / "outside"
    nested.mkdir(parents=True)
    outside.mkdir()
    env_files.write_env_files(project)

    hook_path = tmp_path / "hook.ps1"
    hook_path.write_text(shell_init.shell_init("powershell", include_global=False), encoding="utf-8")
    script_path = tmp_path / "verify.ps1"
    script_path.write_text(
        r'''
$originalPath = $env:PATH
function global:prompt { return "ORIGINAL>" }
. $env:HOOK_PATH
Set-Location $env:NESTED
$firstPrompt = prompt
Write-Output "first=$($env:CSK_PROJECT_ROOT):$firstPrompt"
Set-Location $env:OUTSIDE
$secondPrompt = prompt
$restored = if ($env:PATH -eq $originalPath) { "restored" } else { "changed" }
$active = if ($env:CSK_ACTIVE_ENV) { $env:CSK_ACTIVE_ENV } else { "unset" }
Write-Output ("left={0}:{1}:{2}" -f $active, $restored, $secondPrompt)
''',
        encoding="utf-8",
    )
    environment = {
        **os.environ,
        "HOOK_PATH": str(hook_path),
        "NESTED": str(nested),
        "OUTSIDE": str(outside),
    }
    completed = subprocess.run(
        [executable, "-NoProfile", "-File", str(script_path)],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )
    assert completed.returncode == 0, completed.stderr
    assert f"first={project}:ORIGINAL>" in completed.stdout
    assert "left=unset:restored:ORIGINAL>" in completed.stdout


def _hook_process(shell, tmp_path, project, *, revision="A-warning", path_value=None, config_path=None):
    executable = (shutil.which("pwsh") or shutil.which("powershell")) if shell == "powershell" else shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    home = tmp_path / "home"
    environment = dict(os.environ, CSK_CONFIG=str(config_path or home / "config.json"),
                       PROJECT=str(project), OUTSIDE=str(tmp_path), SHELL=executable,
                       POWERSHELL_TELEMETRY_OPTOUT="1")
    if path_value is not None:
        environment["PATH"] = path_value
    if shell == "powershell":
        hook = tmp_path / "session.ps1"
        driver = tmp_path / "driver.ps1"
        hook.write_text(shell_init.shell_init(shell, include_global=False, revision=revision), encoding="utf-8")
        driver.write_text('''Set-Location -LiteralPath $env:PROJECT
. $env:HOOK_PATH
Set-Location -LiteralPath $env:OUTSIDE
Invoke-CskAutoEnv
Set-Location -LiteralPath $env:PROJECT
Invoke-CskAutoEnv
''', encoding="utf-8")
        argv = [executable, "-NoProfile", "-NonInteractive", "-File", str(driver)]
    else:
        hook = tmp_path / "session.sh"
        hook.write_text(shell_init.shell_init(shell, include_global=False, revision=revision), encoding="utf-8")
        argv = _posix_shell_command(executable, '''cd "$PROJECT"
. "$HOOK_PATH"
cd "$OUTSIDE"
_csk_auto_env
cd "$PROJECT"
_csk_auto_env
''')
    environment["HOOK_PATH"] = str(hook)
    return subprocess.run(argv, env=environment, cwd=tmp_path, capture_output=True, text=True,
                          timeout=_SHELL_HANG_GUARD_SECONDS)


# The emitted shells apply the fixed revision to the inspected bytes and warn only once per canonical path.
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
@pytest.mark.parametrize("revision", ["A-warning", "B-enforcing"])
@pytest.mark.parametrize("state", ["approved", "unknown", "changed", "project-record"])
def test_hook_revision_activations(tmp_path, shell, revision, state):
    from csk import hook_trust

    home = tmp_path / "home"
    project = tmp_path / "workspace's [demo];literal"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    envfile = agents / ("env.ps1" if shell == "powershell" else "env.sh")
    fragment = b"Write-Output 'selected-project'\n" if shell == "powershell" else b"printf '%s\\n' selected-project\n"
    envfile.write_bytes(fragment)
    if state in {"approved", "changed", "project-record"}:
        record = hook_trust.mutate(home, envfile, revoke=False)
        assert record is not None
        if state == "changed":
            envfile.write_bytes(fragment + b"# different digest\n")
        if state == "project-record":
            (home / hook_trust.STATE_FILE).rename(agents / hook_trust.STATE_FILE)
    result = _hook_process(shell, tmp_path, project, revision=revision)
    assert result.returncode == 0, result.stderr
    expected_count = 2 if revision == "A-warning" or state == "approved" else 0
    assert result.stdout.splitlines().count("selected-project") == expected_count, (result.stdout, result.stderr)
    if state == "approved":
        assert "shell_hook_env_" not in result.stderr
    else:
        code = "shell_hook_env_changed" if state == "changed" else "shell_hook_env_unapproved"
        assert result.stderr.count(code) == 1 and result.stderr.count("csk hook approve ") == 1, result.stderr
        # Windows names the file by its case-folded physical identity.
        assert os.path.normcase(str(envfile.resolve())) in os.path.normcase(result.stderr)


# Revision B: a source changed after inspection and an empty project PATH cannot
# switch the bytes the shell evaluates. Revision A keeps the old sourcing by
# path (manager profile 8.5), so it runs the current bytes, and the next
# activation reports the change once.
@pytest.mark.parametrize("revision", ["A-warning", "B-enforcing"])
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
def test_shell_uses_inspection_buffer_and_fixed_helper(tmp_path, monkeypatch, shell, revision):
    from csk import hook_trust
    from csk.terminal import shell_word

    project = tmp_path / "project"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    envfile = agents / ("env.ps1" if shell == "powershell" else "env.sh")
    statement = "Write-Output" if shell == "powershell" else "echo"
    envfile.write_text(statement + " first\n", encoding="ascii")
    hook_trust.mutate(tmp_path / "home", envfile, revoke=False)
    helper = tmp_path / "read-then-edit.py"
    helper.write_text(
        "import sys\nfrom pathlib import Path\n"
        f"sys.path.insert(0, {str(Path(shell_init.__file__).resolve().parents[1])!r})\n"
        "from csk import hook_trust, config, shell_hook_reader\n"
        "p = Path(sys.argv[3])\ninfo = hook_trust.inspect_file(config.config_path().parent, p)\n"
        f"p.write_text({(statement + ' second' + chr(10))!r}, encoding='ascii')\n"
        "sys.stdout.buffer.write(shell_hook_reader.packet(info, sys.argv[1], sys.argv[2]))\n", encoding="utf-8")
    quote = (lambda x: "'" + str(x).replace("'", "''") + "'") if shell == "powershell" else shell_word
    monkeypatch.setattr(shell_init, "_reader", lambda _: f"{quote(sys.executable)} -I {quote(helper.as_posix())}")
    result = _hook_process(shell, tmp_path, project, revision=revision, path_value=str(tmp_path / "absent-tools"))
    assert result.returncode == 0, result.stderr
    sourced = [s for s in result.stdout.splitlines() if s in {"first", "second"}]
    if revision == "B-enforcing":
        assert sourced == ["first"]
    else:
        assert sourced == ["second", "second"]
    assert result.stderr.count("shell_hook_env_changed") == 1


# Revision A never evaluates a buffer. Revision B applies only the exact
# released LF/CRLF templates itself; any other trusted bytes are evaluated as
# inspected, and an untrusted file is skipped.
@pytest.mark.parametrize("name,format_", [("env.sh", "posix"), ("env.ps1", "powershell")])
def test_legacy_hook_template_exact_bytes(tmp_path, name, format_):
    import base64
    import json
    from csk import hook_trust, shell_hook_reader

    project = tmp_path / "project"
    env_files.write_env_files(project)
    path = project / ".agents" / name
    lf = path.read_bytes().replace(b"\r\n", b"\n")
    kind = "root-append"
    cases = [(lf, kind), (lf.replace(b"\n", b"\r\n"), kind),
             (lf.rstrip(b"\n"), "eval"), (b"\xef\xbb\xbf" + lf, "eval"), (lf + b"# changed\n\n", "eval")]
    for (data, b_action), revision, diagnostic in [
        (case, revision, diagnostic) for case in cases
        for revision in ("A-warning", "B-enforcing")
        for diagnostic in (None, "shell_hook_env_unapproved")
    ]:
        info = hook_trust.Inspection(path, data, diagnostic, None)
        expected = "legacy" if revision == "A-warning" else ("skip" if diagnostic else b_action)
        encoded = shell_hook_reader.packet(info, format_, revision)
        if format_ == "powershell":
            result = json.loads(encoded)
            action, content = result["action"], base64.b64decode(result["data"]) + b"."
            notice = result["notice"]
        else:
            _, action_bytes, notice_bytes, content = encoded.split(b"\n", 3)
            action, notice = action_bytes.decode(), notice_bytes.decode()
        assert action == expected
        assert content == (data + b"." if expected == "eval" else b".")
        assert ("shell_hook_env_unapproved" in notice) is (diagnostic is not None)


# Rendering an unusual PowerShell path as one literal argument never inserts controls in the hook or hint.
@pytest.mark.parametrize("path", ["a'b", "semi;literal[dir]", "smart’quote", "line\nfeed"])
def test_powershell_path_literal(path, tmp_path):
    executable = shutil.which("pwsh") or shutil.which("powershell")
    if not executable:
        pytest.skip("PowerShell unavailable")
    import base64
    rendered = shell_init.powershell_word(path)
    assert "\n" not in rendered
    script = tmp_path / "check.ps1"
    script.write_text("$value = " + rendered + "\n[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($value))\n",
                      encoding="utf-8-sig")
    result = subprocess.run([executable, "-NoProfile", "-File", str(script)], capture_output=True, text=True, check=True)
    assert base64.b64decode(result.stdout.strip()) == path.encode("utf-8")


# Project PATH entries cannot shadow the manager's hook reader or interpreter.
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
def test_real_hook_reader_ignores_project_path(tmp_path, shell):
    project = tmp_path / "path-test"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    env_file = agents / ("env.ps1" if shell == "powershell" else "env.sh")
    env_file.write_text("Write-Output 'expected'\n" if shell == "powershell" else "echo expected\n", encoding="ascii")
    result = _hook_process(shell, tmp_path, project, path_value=str(agents / "no-system-tools"))
    assert result.returncode == 0 and result.stdout.splitlines().count("expected") == 2, (result.stdout, result.stderr)
    assert result.stderr.count("shell_hook_env_unapproved") == 1


# In a zsh subshell with a different login shell, reloads install a single prompt and directory callback.
def test_zsh_callbacks_follow_running_shell(tmp_path):
    executable = shutil.which("zsh")
    if executable is None:
        pytest.skip("zsh is unavailable")
    hook = tmp_path / "entry.zsh"
    hook.write_text(shell_init.shell_init("zsh", include_global=False), encoding="utf-8")
    script = '. "$HOOK_PATH"; . "$HOOK_PATH"; print -l -- ${precmd_functions[@]} ${chpwd_functions[@]}'
    result = subprocess.run(_posix_shell_command(executable, script), cwd=tmp_path, capture_output=True,
                            text=True, env=dict(os.environ, HOOK_PATH=str(hook), SHELL="/bin/bash"), check=True)
    assert result.stdout.splitlines().count("_csk_auto_env") == 2


# An approved custom fragment locates sibling data through its selected path across reactivation and spaces.
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
def test_approved_fragment_resolves_sibling_from_active_env(tmp_path, shell):
    from csk import hook_trust

    project = tmp_path / "project with spaces"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    (agents / "project label.txt").write_text("sibling=local\n", encoding="utf-8")
    if shell == "powershell":
        fragment = agents / "env.ps1"
        text = '''$envDir = Split-Path -LiteralPath $env:CSK_ACTIVE_ENV
Get-Content -LiteralPath (Join-Path $envDir 'project label.txt')
'''
    else:
        fragment = agents / "env.sh"
        text = '''env_dir=$(dirname -- "$CSK_ACTIVE_ENV")
IFS= read -r label < "$env_dir/project label.txt"
printf '%s\\n' "$label"
'''
    fragment.write_text(text, encoding="utf-8")
    assert hook_trust.mutate(tmp_path / "home", fragment, revoke=False) is not None
    result = _hook_process(shell, tmp_path, project)
    assert result.returncode == 0 and result.stdout.splitlines() == ["sibling=local"] * 2, result.stderr
    assert result.stderr == ""


# Git Bash and Cygwin name files like /d/project, which the native Windows trust
# reader cannot open, and MSYS argument conversion skips names such as one with
# ';' (the hosted Windows runner showed D:\D\A\_TEMP\...). A hook for a native
# Windows reader therefore hands it the path cygpath gives, and falls back to
# the shell path when cygpath fails. The shell still sources and records the
# file by its own path, as 0.24.1 did. Controls: another OSTYPE never runs
# cygpath, and a hook for a POSIX reader has no conversion at all. Limit: real
# bash or zsh on this host with OSTYPE set and a fake cygpath and reader; the
# real MSYS behaviour is exercised only by the Windows CI tests above.
@pytest.mark.skipif(os.name == "nt", reason="the fake cygpath and reader are POSIX scripts")
@pytest.mark.parametrize("case", ["msys", "cygwin", "cygpath-fails", "linux-gnu", "posix-reader"])
@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_native_windows_reader_gets_the_cygpath_path(tmp_path, monkeypatch, shell, case):
    from csk.terminal import shell_word

    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")
    project = tmp_path / "workspace's [demo];literal"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    env_file = agents / "env.sh"
    env_file.write_text("printf 'sourced=%s\\n' \"$CSK_ACTIVE_ENV\"\n", encoding="utf-8")
    log = tmp_path / "calls.log"
    cygpath = tmp_path / "fake-cygpath"
    cygpath.write_text('#!/bin/sh\nprintf \'cygpath %s|%s\\n\' "$1" "$2" >> "$CALL_LOG"\n'
                       + ("exit 1\n" if case == "cygpath-fails" else 'printf \'W:%s\\n\' "$2"\n'))
    reader = tmp_path / "fake-reader"
    # A valid "legacy" packet: revision A sources the file by path.
    reader.write_text('#!/bin/sh\nprintf \'reader %s\\n\' "$3" >> "$CALL_LOG"\nprintf \'key\\nlegacy\\n\\n.\'\n')
    cygpath.chmod(0o755)
    reader.chmod(0o755)
    monkeypatch.setattr(shell_init, "_native_windows_reader", lambda: case != "posix-reader")
    monkeypatch.setattr(shell_init, "_CYGPATH", str(cygpath))
    monkeypatch.setattr(shell_init, "_reader", lambda _shell: shell_word(str(reader)))
    hook = tmp_path / "hook.sh"
    hook.write_text(shell_init.shell_init(shell, include_global=False), encoding="utf-8")
    assert ("fake-cygpath" in hook.read_text(encoding="utf-8")) == (case != "posix-reader")
    ostype = case if case in {"cygwin", "linux-gnu"} else "msys"
    result = subprocess.run(
        _posix_shell_command(executable, f'OSTYPE={ostype}\ncd "$PROJECT"\n. "$HOOK_PATH"\n'),
        env=dict(os.environ, CALL_LOG=str(log), PROJECT=str(project), HOOK_PATH=str(hook)),
        cwd=tmp_path, capture_output=True, text=True, timeout=_SHELL_HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    shell_path = f"{project}/.agents/env.sh"
    converted = case in {"msys", "cygwin"}
    expected = ([f"cygpath -w|{shell_path}"] if converted or case == "cygpath-fails" else [])
    expected.append(f"reader {'W:' if converted else ''}{shell_path}")
    assert log.read_text(encoding="utf-8").splitlines() == expected
    assert result.stdout.splitlines() == [f"sourced={shell_path}"]


def _selected_fragment(tmp_path, shell, condition):
    """A project whose fragment the hook selects but whose trust cannot be established."""
    from csk import hook_trust

    project = tmp_path / "workspace's [demo];literal"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    name = "env.ps1" if shell == "powershell" else "env.sh"
    text = b"Write-Output 'selected-project'\n" if shell == "powershell" else b"printf '%s\\n' selected-project\n"
    config_path = None
    if condition == "linked-fragment":
        target = tmp_path / "elsewhere" / name
        target.parent.mkdir()
        target.write_bytes(text)
        (agents / name).symlink_to(target)
    elif condition == "linked-agents":
        agents.rmdir()
        target = tmp_path / "elsewhere"
        target.mkdir()
        (target / name).write_bytes(text)
        agents.symlink_to(target, target_is_directory=True)
    else:
        (agents / name).write_bytes(text)
        home = tmp_path / "home"
        assert hook_trust.mutate(home, agents / name, revoke=False) is not None
        if condition == "group-writable-home":
            home.chmod(0o775)
        elif condition == "linked-home":
            alias = tmp_path / "home-alias"
            alias.symlink_to(home, target_is_directory=True)
            config_path = alias / "config.json"
    return project, config_path


# Manager profile 8.1/8.5 (revision A): a selected fragment whose trust cannot be
# established (linked fragment or directory, an approval in a group-writable or
# linked manager home) is unapproved. A warns once per session and still sources
# it by path on every activation; B warns once and never sources it. Neither
# prints anything but the spec diagnostic. The approved control is the
# "approved" case of test_hook_revision_activations.
@pytest.mark.skipif(os.name == "nt", reason="POSIX links and modes")
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
@pytest.mark.parametrize("revision", ["A-warning", "B-enforcing"])
@pytest.mark.parametrize("condition", ["linked-fragment", "linked-agents", "group-writable-home", "linked-home"])
def test_uninspectable_fragment_warns_once_and_keeps_revision_a_sourcing(tmp_path, shell, revision, condition):
    project, config_path = _selected_fragment(tmp_path, shell, condition)
    result = _hook_process(shell, tmp_path, project, revision=revision, config_path=config_path)
    assert result.returncode == 0, result.stderr
    expected = 2 if revision == "A-warning" else 0
    assert result.stdout.splitlines().count("selected-project") == expected, (result.stdout, result.stderr)
    assert result.stderr.count("shell_hook_env_unapproved") == 1, result.stderr
    assert result.stderr.count("csk hook approve ") == 1
    assert "cannot inspect" not in result.stderr and "Traceback" not in result.stderr
    assert "rerun csk shell-init" not in result.stderr


# When the trust check cannot run at all (an interpreter removed by a package
# upgrade, or a reader that prints no valid decision), the hook treats the file
# as unapproved: one notice per session naming the path, the approval command
# and the rerun hint; revision A still sources the file by path, B skips it.
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
@pytest.mark.parametrize("revision", ["A-warning", "B-enforcing"])
@pytest.mark.parametrize("reader", ["missing-interpreter", "malformed-output"])
def test_unavailable_reader_falls_back_once(tmp_path, monkeypatch, shell, revision, reader):
    if os.name == "nt" and shell != "powershell":
        pytest.skip("the POSIX notice names the Git Bash spelling of the path")
    project = tmp_path / "workspace's [demo];literal"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    envfile = agents / ("env.ps1" if shell == "powershell" else "env.sh")
    envfile.write_bytes(b"Write-Output 'selected-project'\n" if shell == "powershell"
                        else b"printf '%s\\n' selected-project\n")
    if reader == "missing-interpreter":
        command = [str(tmp_path / "removed-keg" / "bin" / "python"), "-I", "-m", "csk.shell_hook_reader"]
    else:
        command = [sys.executable, "-I", "-c", "print('{\"unexpected\": 1}')"]
    if shell == "powershell":
        rendered = " ".join(shell_init.powershell_word(item) for item in command)
    else:
        from csk.terminal import shell_word
        rendered = " ".join(shell_word(item) for item in command)
    monkeypatch.setattr(shell_init, "_reader", lambda _: rendered)
    result = _hook_process(shell, tmp_path, project, revision=revision)
    assert result.returncode == 0, result.stderr
    expected = 2 if revision == "A-warning" else 0
    assert result.stdout.splitlines().count("selected-project") == expected, (result.stdout, result.stderr)
    assert result.stderr.count("shell_hook_env_unapproved") == 1, result.stderr
    assert result.stderr.count("rerun csk shell-init --install") == 1
    assert "No such file" not in result.stderr and "not recognized" not in result.stderr
    assert str(project) in result.stderr or shell == "powershell"


# A fallback notice never writes control bytes from a hostile directory name to
# the terminal, and its approval command is one valid shell word.
@pytest.mark.skipif(os.name == "nt", reason="Windows file names cannot hold control characters")
@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_fallback_notice_escapes_controls(tmp_path, monkeypatch, shell):
    project = tmp_path / "evil\x1b]0;title\x07 dir"
    (project / ".agents").mkdir(parents=True)
    (project / ".agents" / "env.sh").write_bytes(b"printf '%s\\n' selected-project\n")
    from csk.terminal import shell_word
    monkeypatch.setattr(shell_init, "_reader", lambda _: shell_word(str(tmp_path / "removed" / "python")))
    result = _hook_process(shell, tmp_path, project)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines().count("selected-project") == 2
    assert result.stderr.count("shell_hook_env_unapproved") == 1
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr


def _fake_keg(prefix: Path, version: str) -> Path:
    """A Homebrew-style keg whose interpreter runs the interpreter running this test."""
    keg = prefix / "Cellar" / "cocoaskills" / version
    keg.mkdir(parents=True)
    if sys.prefix != sys.base_prefix:
        # A venv interpreter finds its pyvenv.cfg next to the path it was run by.
        (keg / "libexec").symlink_to(sys.prefix, target_is_directory=True)
        return keg / "libexec" / "bin" / Path(sys.executable).name
    (keg / "libexec" / "bin").mkdir(parents=True)
    python = keg / "libexec" / "bin" / "python"
    python.symlink_to(sys.executable)
    return python


def _link_opt(prefix: Path, version: str) -> None:
    opt = prefix / "opt" / "cocoaskills"
    opt.parent.mkdir(exist_ok=True)
    if opt.is_symlink():
        opt.unlink()
    opt.symlink_to(Path("..") / "Cellar" / "cocoaskills" / version, target_is_directory=True)


# The opt alias replaces the versioned keg only while it points at the running
# keg and reaches an executable interpreter; other paths are kept unchanged.
@pytest.mark.skipif(os.name == "nt", reason="Homebrew layout")
def test_stable_interpreter_prefers_homebrew_opt_alias(tmp_path):
    prefix = tmp_path / "brew"
    current = _fake_keg(prefix, "0.25.0")
    _fake_keg(prefix, "0.24.1")
    assert shell_init._stable_interpreter(current) == current  # no opt link yet
    _link_opt(prefix, "0.25.0")
    stable = shell_init._stable_interpreter(current)
    assert stable == prefix / "opt" / "cocoaskills" / current.relative_to(prefix / "Cellar" / "cocoaskills" / "0.25.0")
    assert "Cellar" not in stable.parts
    _link_opt(prefix, "0.24.1")  # opt follows a different keg: keep the running one
    assert shell_init._stable_interpreter(current) == current
    elsewhere = tmp_path / "venv" / "bin" / "python"
    assert shell_init._stable_interpreter(elsewhere) == elsewhere


# A site installation runs the reader by module name under -I, so the hook
# embeds no versioned site-packages path; other installations embed the file.
def test_reader_command_for_site_and_source_installs(monkeypatch):
    package_root = Path(shell_init.__file__).resolve().parent.parent
    import site
    monkeypatch.setattr(site, "getsitepackages", lambda: [str(package_root)])
    assert shell_init._reader_argv()[1:] == ["-I", "-m", "csk.shell_hook_reader"]
    monkeypatch.setattr(site, "getsitepackages", lambda: [str(package_root.parent / "elsewhere")])
    assert shell_init._reader_argv()[1:] == ["-I", package_root / "csk" / "shell_hook_reader.py"]


# -I keeps a project's working directory out of sys.path: a planted csk package
# in the current directory is never imported by the module-form reader.
def test_module_reader_ignores_planted_package(tmp_path):
    probe = subprocess.run([sys.executable, "-I", "-c", "import csk"], capture_output=True, cwd=tmp_path)
    if probe.returncode != 0:
        pytest.skip("csk is not importable in isolated mode from this interpreter")
    planted = tmp_path / "csk"
    planted.mkdir()
    marker = tmp_path / "hijacked"
    (planted / "__init__.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    (planted / "shell_hook_reader.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    project = tmp_path / "project"
    (project / ".agents").mkdir(parents=True)
    (project / ".agents" / "env.sh").write_text("echo hi\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-I", "-m", "csk.shell_hook_reader", "posix", "A-warning", str(project / ".agents" / "env.sh")],
        capture_output=True, cwd=tmp_path, env=dict(os.environ, CSK_CONFIG=str(tmp_path / "home" / "config.json")))
    assert result.returncode == 0, result.stderr
    assert result.stdout.split(b"\n")[1] == b"legacy" and not marker.exists()


# A cached hook keeps working after a Homebrew-style upgrade removes the keg it
# was generated from: it runs the opt alias, so the reader still decides (one
# unapproved notice, no rerun hint) and revision A sources the file. Control: a
# hook that embeds the versioned keg falls back after the cleanup.
@pytest.mark.skipif(os.name == "nt", reason="Homebrew layout")
@pytest.mark.parametrize("stabilized", [True, False])
@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
def test_cached_hook_survives_keg_cleanup(tmp_path, monkeypatch, shell, stabilized):
    prefix = tmp_path / "brew"
    project = tmp_path / "project"
    (project / ".agents").mkdir(parents=True)
    envfile = project / ".agents" / ("env.ps1" if shell == "powershell" else "env.sh")
    envfile.write_bytes(b"Write-Output 'selected-project'\n" if shell == "powershell"
                        else b"printf '%s\\n' selected-project\n")
    old = _fake_keg(prefix, "0.25.0")
    _link_opt(prefix, "0.25.0")
    if not stabilized:
        monkeypatch.setattr(shell_init, "_stable_interpreter", lambda executable: executable)
    monkeypatch.setattr(sys, "executable", str(old))
    cached = shell_init._reader("powershell" if shell == "powershell" else "posix")
    monkeypatch.undo()
    assert ("Cellar" in cached) is not stabilized
    _fake_keg(prefix, "0.25.1")
    _link_opt(prefix, "0.25.1")
    shutil.rmtree(prefix / "Cellar" / "cocoaskills" / "0.25.0")
    monkeypatch.setattr(shell_init, "_reader", lambda _: cached)
    result = _hook_process(shell, tmp_path, project)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines().count("selected-project") == 2, (result.stdout, result.stderr)
    assert result.stderr.count("shell_hook_env_unapproved") == 1, result.stderr
    assert ("rerun csk shell-init --install" in result.stderr) is not stabilized


_PS_ENCODINGS = {
    "utf8-bom": "﻿Write-Output 'selected-project'\n".encode("utf-8"),
    "utf16le-bom": "﻿Write-Output 'selected-project'\n".encode("utf-16-le"),
    "latin1-comment": b"# caf\xe9 is not UTF-8\nWrite-Output 'selected-project'\n",
}


# X2: PowerShell fragments the old hook sourced (a byte order mark, UTF-16, or
# bytes that are not UTF-8) still activate. Revision A sources them by path, so
# PowerShell decodes them itself; revision B decodes approved bytes the way
# PowerShell decodes a script file. Neither throws inside the prompt.
@pytest.mark.parametrize("revision", ["A-warning", "B-enforcing"])
@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("encoding", sorted(_PS_ENCODINGS))
def test_powershell_fragment_encodings_activate(tmp_path, revision, approved, encoding):
    from csk import hook_trust

    project = tmp_path / "project"
    agents = project / ".agents"
    agents.mkdir(parents=True)
    envfile = agents / "env.ps1"
    envfile.write_bytes(_PS_ENCODINGS[encoding])
    if approved:
        assert hook_trust.mutate(tmp_path / "home", envfile, revoke=False) is not None
    result = _hook_process("powershell", tmp_path, project, revision=revision)
    assert result.returncode == 0, result.stderr
    expected = 2 if revision == "A-warning" or approved else 0
    assert result.stdout.splitlines().count("selected-project") == expected, (result.stdout, result.stderr)
    assert "Exception" not in result.stderr and "csk: " + str(envfile) not in result.stderr
    assert result.stderr.count("shell_hook_env_unapproved") == (0 if approved else 1)
