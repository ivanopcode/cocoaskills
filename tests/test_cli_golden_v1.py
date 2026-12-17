"""Byte-identical released v1 CLI behaviour without the opt-in.

The committed files in ``tests/fixtures/cli-golden-v1/`` preserve the original
capture from released commit ``ac840828d947d0559b9dd18dcc783bc422a4b341``.
The active gate renders that released source and the candidate under the same
Python interpreter because argparse help wrapping changed after Python 3.12.
Audit, init and Windows SSH help permit only the explicit differences below.
Both runs use the terminal width from ``base_run_env`` and capture through
``StringIO(newline="\\n")``; line endings remain byte-exact and only path
separators are normalized.

The command matrix covers every v1 command, including all ``--help`` texts.
The draft ``csk check`` subcommand does not exist in the release, and its
absence remains covered by ``test_cli_check_absent_without_opt_in`` in
``tests/test_cli.py``.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

import cli_golden_v1_support as golden_support
from cli_golden_v1_support import (
    COMMITTED_COMMANDS,
    CLIOutput,
    PINNED_COLUMNS,
    base_run_env,
    build_pristine_fixture,
    extract_release_source,
    render_argv,
    repoint_config_paths,
    repoint_run_copy,
    run_cli,
    tokenize_output,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DIR = Path(__file__).parent / "fixtures" / "cli-golden-v1"
EXPECTED_GOLDEN_COMMIT = "ac840828d947d0559b9dd18dcc783bc422a4b341"


def _normalize(data: bytes, *, separator: str = os.sep) -> bytes:
    """Normalize text paths only; preserve JSON escaping and exact line endings."""
    if separator != "/":
        try:
            json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        else:
            # JSON backslash pairs encode path separators; replacing them here
            # would turn ``\\\\`` into ``//`` and corrupt the compared value.
            return data
        return data.replace(separator.encode("utf-8"), b"/")
    return data


@pytest.fixture(scope="module")
def pristine_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = Path(os.path.realpath(tmp_path_factory.mktemp("golden-v1-pristine")))
    build_pristine_fixture(root)
    return root


@pytest.fixture(scope="module")
def released_v1_source(tmp_path_factory: pytest.TempPathFactory) -> Path:
    destination = tmp_path_factory.mktemp("released-v1-source")
    return extract_release_source(
        EXPECTED_GOLDEN_COMMIT, destination, cwd=PROJECT_ROOT
    )


def _command_ids() -> list[str]:
    return [command.slug for command in COMMITTED_COMMANDS]


def _run_command_copy(
    source_root: Path,
    command_slug: str,
    *,
    pristine_root: Path,
    tmp_path: Path,
    label: str,
) -> tuple[CLIOutput, Path]:
    command = next(item for item in COMMITTED_COMMANDS if item.slug == command_slug)
    run_root = Path(os.path.realpath(tmp_path / f"{label}-{command_slug}"))
    shutil.copytree(pristine_root, run_root, symlinks=True)
    repoint_run_copy(run_root, pristine_root)
    if os.name == "nt":
        # A copied home inherits the temp directory's DACL (a CI runner's grants
        # other principals write access) and the token owner, so both CLIs
        # would replay the untrusted-home path and word it by release. csk
        # provisions a home it creates; give the fixture that state, which the
        # plain POSIX mkdir already has.
        from csk.builds import cache

        cache.provision_manager_home(run_root / "home")

    env = base_run_env(run_root)
    for key, value in command.env:
        env[key] = (
            value.replace("{ROOT}", str(run_root)) if value is not None else None
        )
    cwd = run_root / command.cwd_rel if command.cwd_rel else run_root
    return run_cli(source_root, render_argv(command, run_root), cwd=cwd, env=env), run_root


# Independent expected schema-1 feature delta; every other released byte is still compared.
_POSTURE_WARNING = (
    b"warning: security_posture_permissive: set security_posture: hardened in the machine "
    b"configuration to adopt the hardened defaults after upgrading to configuration schema 2 or newer. "
    b"Schema 1 rejects that field. You can set audit.mode and audit.registry_policy "
    b"to strict and list allowed_sources.\n"
)
_POSTURE_TEXT = (
    b"security_posture: permissive (profile)\nhook-trust: A-warning (shipped)\n"
    b"registry-policy: advisory (profile)\naudit-mode: advisory (profile)\nsource-allowlist: 0 (profile)\n"
)


def _posture_expected_json(released: bytes) -> bytes:
    assert released.count(b'    "skillfile_present":') == 1
    rows = [
        {"gate": "security_posture", "source": "profile", "value": "permissive"},
        {"gate": "hook-trust", "source": "shipped", "value": "A-warning"},
        {"gate": "registry-policy", "source": "profile", "value": "advisory"},
        {"gate": "audit-mode", "source": "profile", "value": "advisory"},
        {"gate": "source-allowlist", "source": "profile", "value": 0},
    ]
    lines = json.dumps(rows, indent=2, sort_keys=True).splitlines()
    field = '    "security_posture_rows": ' + lines[0] + '\n'
    field += '\n'.join('    ' + line for line in lines[1:]) + ',\n'
    return released.replace(b'    "skillfile_present":', field.encode() + b'    "skillfile_present":')


def _windows_reader_activation(addition: bytes, fixtures: Path) -> bytes:
    """Swap the POSIX activation's reader call for the native Windows reader's.

    Only these two lines differ: under Git Bash or Cygwin the hook converts the
    path for a native Windows reader with cygpath first. The rest stays bound.
    """
    head = (
        b"    local _csk_packet _csk_key _csk_action _csk_notice _csk_bytes _csk_seen\n"
        b'    _csk_packet="$(@READER@ posix @REVISION@ "$env_file" 2>/dev/null)" || _csk_packet=\n'
    )
    assert addition.startswith(head)
    return (fixtures / "posix-windows-reader.txt").read_bytes() + addition[len(head):]


# The Windows expectation for the emitted POSIX hook is checked on every host:
# the reviewed fixtures, with the reader call swapped as the golden does on
# Windows, are exactly the block a hook for a native Windows reader emits.
# Control: a hook for a POSIX reader still emits the plain reviewed block.
def test_windows_reader_activation_fixture_matches_the_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    from csk import shell_init

    fixtures = PROJECT_ROOT / "tests/fixtures/shell-hook-activation"
    plain = (fixtures / "posix.txt").read_bytes()
    windows = _windows_reader_activation(plain, fixtures)
    monkeypatch.setattr(shell_init, "_reader", lambda _shell: "READER")

    def emitted(native: bool) -> bytes:
        monkeypatch.setattr(shell_init, "_native_windows_reader", lambda: native)
        return shell_init.shell_init("zsh").encode()

    def bound(block: bytes) -> bytes:
        return block.replace(b"@READER@", b"READER").replace(b"@REVISION@", b"A-warning")

    assert emitted(True).count(bound(windows)) == 1 and bound(plain) not in emitted(True)
    assert emitted(False).count(bound(plain)) == 1 and b"cygpath" not in emitted(False)


@pytest.mark.parametrize("slug", _command_ids())
def test_cli_v1_golden_byte_identical(
    slug: str,
    pristine_root: Path,
    released_v1_source: Path,
    tmp_path: Path,
) -> None:
    candidate, candidate_root = _run_command_copy(
        PROJECT_ROOT / "src",
        slug,
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="candidate",
    )
    released, released_root = _run_command_copy(
        released_v1_source,
        slug,
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="released",
    )

    if sys.platform == "win32" and slug in {"install-help", "upgrade-help"}:
        # Only Windows's declared agent route differs; every surrounding byte
        # remains compared to the release. POSIX has no help exception here.
        old = (
            b"                        flag or 'auto' adopts SSH_AUTH_SOCK (env:\n"
            b"                        CSK_BUILD_SSH_AGENT)\n"
        )
        new = (
            b"                        flag or 'auto' selects the standard Windows agent pipe\n"
            b"                        (env: CSK_BUILD_SSH_AGENT)\n"
        )
        assert released.stdout.count(old) == 1
        released = CLIOutput(
            exit_code=released.exit_code, stdout=released.stdout.replace(old, new),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )

    if slug in {"shell-init-zsh", "shell-init-powershell"}:
        # Bind only the new activation block to its reviewed bytes. The rest of
        # each emitted hook, including its prompt and global behavior, stays frozen.
        from dataclasses import replace
        from csk.terminal import shell_word

        shell = "posix" if slug == "shell-init-zsh" else "powershell"
        helper = (PROJECT_ROOT / "src/csk/shell_hook_reader.py").resolve()
        python = Path(sys.executable).absolute()
        if shell == "powershell":
            reader = "'" + str(python).replace("'", "''") + "' -I '" + str(helper).replace("'", "''") + "'"
            old_start, old_end = b"    $env:CSK_OLD_PATH = $env:PATH", b"    $env:CSK_ACTIVE_ENV = $envFile\n"
            old_test = b"    if (Test-Path $candidate) { $envFile = $candidate; break }"
            assert released.stdout.count(old_test) == 1
            released = replace(released, stdout=released.stdout.replace(old_test, old_test.replace(
                b"Test-Path $candidate", b"Test-Path -LiteralPath $candidate -PathType Leaf")))
        else:
            shell_test = b'case "$SHELL" in\n  *zsh*)\n'
            assert released.stdout.count(shell_test) == 1
            released = replace(released, stdout=released.stdout.replace(shell_test, b'case "${ZSH_VERSION:+zsh}" in\n  zsh)\n'))
            registration = b"    add-zsh-hook chpwd _csk_auto_env 2>/dev/null || true\n"
            assert released.stdout.count(registration) == 1
            released = replace(released, stdout=released.stdout.replace(registration, registration +
                b"    add-zsh-hook -d precmd _csk_auto_env 2>/dev/null || true\n"
                b"    add-zsh-hook precmd _csk_auto_env 2>/dev/null || true\n"))
            reader = f"{shell_word(python.as_posix())} -I {shell_word(helper.as_posix())}"
            old_start, old_end = b'    CSK_OLD_PATH="$PATH"', b'    . "$env_file"\n'
        start = released.stdout.index(old_start)
        end = released.stdout.index(old_end, start) + len(old_end)
        fixtures = PROJECT_ROOT / "tests/fixtures/shell-hook-activation"
        addition = (fixtures / f"{shell}.txt").read_bytes()
        if shell == "posix" and os.name == "nt":
            addition = _windows_reader_activation(addition, fixtures)
        addition = addition.replace(b"@READER@", os.fsencode(reader)).replace(b"@REVISION@", b"A-warning")
        released = replace(released, stdout=released.stdout[:start] + addition + released.stdout[end:])

    if slug == "status-help":
        # Only the attestation flag's compatibility note changes; the complete surrounding help stays exact.
        old = b"  --attest    re-check installed skills against trusted audit registries\n"
        new = old + b"              (incompatible with --json and --check)\n"
        assert released.stdout.count(old) == 1
        released = CLIOutput(
            exit_code=released.exit_code, stdout=released.stdout.replace(old, new),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )

    if slug == "skill-check-help":
        # Only the --network option, its Notes paragraph and its example differ;
        # every surrounding released help byte stays under exact comparison.
        old_usage = b"[--locale LOCALE] [--json] path"
        new_usage = b"[--locale LOCALE] [--network] [--json] path"
        old_option = b"  --json           print machine-readable issues\n"
        new_option = (
            b"  --network        probe declared HTTP(S) dependency URLs for redirects (one\n"
            b"                   discovery request per URL without credential helpers,\n"
            b"                   prompts, extra headers or cookies)\n"
            b"  --json           print machine-readable issues\n"
        )
        old_notes = b"  git snapshot resolved from Skillfile.json.\n"
        new_notes = (
            b"  git snapshot resolved from Skillfile.json.\n"
            b"  Offline checks validate declared dependency and build repository URLs and\n"
            b"  spelling consistency within the manifest. --network adds one discovery request\n"
            b"  per declared HTTP(S) URL (two HTTP requests if ~/.netrc answers a challenge)\n"
            b"  and reports redirects as errors and unverified URLs as warnings.\n"
        )
        old_example = b"  csk skill check .\n"
        new_example = b"  csk skill check .\n  csk skill check --network .\n"
        for marker in (old_usage, old_option, old_notes, old_example):
            assert released.stdout.count(marker) == 1
        released = CLIOutput(
            exit_code=released.exit_code,
            stdout=(
                released.stdout.replace(old_usage, new_usage)
                .replace(old_option, new_option)
                .replace(old_notes, new_notes)
                .replace(old_example, new_example)
            ),
            stderr=released.stderr,
            version=released.version,
            terminal_width=released.terminal_width,
        )

    if slug == "audit-help":
        # Keep every other help byte under the released comparison. The
        # token option is the one intentional security-related difference.
        old_usage = b"[--token TOKEN]"
        old_option = (
            b"  --token TOKEN         auditor token for --publish (or set\n"
            b"                        CSK_REGISTRY_TOKEN)\n"
        )
        new_option = (
            b"  --token-file PATH     read the registry token from a regular UTF-8 file,\n"
            b"                        private on POSIX (or set CSK_REGISTRY_TOKEN)\n"
        )
        assert released.stdout.count(old_usage) == 1
        assert released.stdout.count(old_option) == 1
        released = CLIOutput(
            exit_code=released.exit_code,
            stdout=released.stdout.replace(old_usage, b"[--token-file PATH]").replace(old_option, new_option),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )

    if slug in {"bare", "help", "bootstrap-help"}:
        # Optional bootstrap changes exactly these released help lines.
        replacements = (
            [(b"Create global config (interactive, or scripted with\n                        flags).",
              b"Create the optional machine config.")]
            if slug != "bootstrap-help" else
            [(b"Asks for machine-level settings: skills_root, preferred_locale, and default_agents. "
              b"Shell profile changes are not required. Flags override the prompts; "
              b"--non-interactive disables prompting entirely.",
              b"csk runs with in-memory defaults until a command writes machine settings. "
              b"Use bootstrap to save them explicitly. The default skills root is the "
              b"skills directory beside config.json."),
             (b"never prompt; fail instead", b"accepted for compatibility; bootstrap never prompts")]
        )
        expected_stdout = released.stdout
        for old_line, new_line in replacements:
            assert expected_stdout.count(old_line) == 1
            expected_stdout = expected_stdout.replace(old_line, new_line)
        released = CLIOutput(exit_code=released.exit_code, stdout=expected_stdout, stderr=released.stderr,
                             version=released.version, terminal_width=released.terminal_width)

    if slug in {"bare", "help", "init-help"}:
        # Only the declared init policy and unified v0.25.0 root help change;
        # all other help bytes remain compared to the immutable release.
        old = (
            b"    init                Create project Skillfile.json and CocoaSkill gitignore\n"
            b"                        block.\n"
            if slug in {"bare", "help"} else
            b"  <project>/Skillfile.json and <project>/.gitignore.\n"
        )
        new = (
            b"    init                Create project Skillfile.json and local Git exclude\n"
            b"                        block.\n"
            if slug in {"bare", "help"} else
            b"  <project>/Skillfile.json and Git common info/exclude.\n"
        )
        assert released.stdout.count(old) == 1
        expected_stdout = released.stdout.replace(old, new)
        if slug == "init-help":
            old_example = b"Examples:\n  csk init\n"
            new_example = b"Examples:\n  csk project init\n"
            assert expected_stdout.count(old_example) == 1
            expected_stdout = expected_stdout.replace(old_example, new_example)
        if slug in {"bare", "help"}:
            # Explicit v0.25.0 unified root help replacements.
            root_replacements = [
                (b"usage: csk [-h] [--version]\n",
                 b"usage: csk [-h] [--version] [--non-interactive]\n"),
                (b"CocoaSkill local skill manager\n",
                 b"CocoaSkill local skill and managed environment manager\n"),
                (b"{bootstrap,init,skill,",
                 b"{bootstrap,init,ignore-mode,skill,"),
                (b"status,gc,add",
                 b"status,gc,recover,doctor,completion,schema,profile,env,run,gateway,catalog,local-model,agents,cache,add"),
                (b"    skill               Inspect and validate skill repositories.\n",
                 b"    ignore-mode         Show or migrate project-local ignore placement.\n"
                 b"    skill               Inspect and validate skill repositories.\n"),
                (b"    install             Apply Skillfile.json using local refs. Missing git URL\n"
                 b"                        sources are cloned.\n",
                 b"    install             Apply Skillfile.json using local refs (alias for 'csk\n"
                 b"                        project install').\n"),
                (b"    update              Fetch all local skill repositories under skills_root.\n",
                 b"    update              Fetch all local skill repositories under skills_root\n"
                 b"                        (alias for 'csk project update').\n"),
                (b"    status              Show manifest vs installed state.\n",
                 b"    status              Show manifest vs installed state (alias for 'csk\n"
                 b"                        project status').\n"),
                (b"    add                 ",
                 b"    recover             Inspect or roll back unfinished installations using\n"
                 b"                        recorded journals.\n"
                 b"    doctor              Run read-only health checks for config, store,\n"
                 b"                        harnesses, shims, and recovery.\n"
                 b"    completion          Generate shell completion script for bash, zsh, fish,\n"
                 b"                        or powershell.\n"
                 b"    schema              Inspect registered CLI commands and supported\n"
                 b"                        manifest/wire schemas.\n"
                 b"    profile             Install, update, inspect, and roll back agent profiles\n"
                 b"    env                 Inspect, materialize, and repair managed agent homes\n"
                 b"    run                 Launch a managed agent harness\n"
                 b"    gateway             Manage authenticated network gateways and credential\n"
                 b"                        custody.\n"
                 b"    catalog             Manage Git-backed skill, profile, gateway template,\n"
                 b"                        and model catalogs.\n"
                 b"    local-model         Search, recommend, install, and manage local model\n"
                 b"                        backends.\n"
                 b"    agents              Show overview of managed agent commands (compatibility\n"
                 b"                        alias).\n"
                 b"    cache               Manage cached snapshots.\n"
                 b"    add                 "),
                (b"    config              Inspect csk config.\n",
                 b"    config              Inspect and update csk configuration.\n"),
                (b"  --version             print csk version and exit\n",
                 b"  --version             print csk version and exit\n"
                 b"  --non-interactive     refuse interactive prompts immediately\n"),
                (b"Local documentation index:\n"
                 b"  csk bootstrap          create ~/.cocoaskills/config.json\n"
                 b"  csk init [path]        create project Skillfile.json and gitignore block\n"
                 b"  csk install [target]   apply Skillfile.json; clone missing URL sources\n"
                 b"  csk update             fetch local skill repositories\n"
                 b"  csk upgrade [target]   fetch the target dependency closure, then install\n"
                 b"  csk status [target]    show manifest vs installed state\n"
                 b"  csk global <command>   manage user-wide global skills\n"
                 b"  csk audit [target]     run deterministic security audit\n"
                 b"  csk skill check <dir>  validate one skill directory\n"
                 b"  csk list               list configured projects and skills\n"
                 b"  csk project add        add a configured project\n"
                 b"  csk project resolve    show current checkout resolution\n"
                 b"  csk config show        show config path and content\n"
                 b"  csk shell-init         print or install shell hook code\n",
                 b"Primary commands:\n"
                 b"  csk project <cmd>      init, add, set, install, update, status, remove, trust, resolve\n"
                 b"  csk profile <cmd>      install, update, rollback, list, status, remove, exec, compose\n"
                 b"  csk config <cmd>       get, set, unset, effective, show, build-ssh, build-https\n"
                 b"  csk env <cmd>          status, materialize, repair\n"
                 b"  csk run [target]       launch a managed harness (--harness claude|codex|...)\n"
                 b"  csk gateway <cmd>      add, list, show, alias, sync, remove, login, logout, status\n"
                 b"  csk catalog <cmd>      add, list, show, update, remove\n"
                 b"  csk local-model <cmd>  search, recommend, install, add, list, show, start, stop, status, remove\n"
                 b"  csk skill check <dir>  validate one skill directory\n"
                 b"  csk audit [target]     run deterministic security audit\n"
                 b"  csk doctor             read-only machine health summary\n"
                 b"  csk gc                 collect unreferenced store entries (--dry-run, --json)\n"
                 b"  csk recover            inspect or roll back unfinished transactions\n"
                 b"  csk completion <sh>    generate shell completion script (bash|zsh|fish|powershell)\n"
                 b"  csk schema [list|show] inspect registered CLI commands and supported schemas\n\n"
                 b"Compatibility aliases: csk init, install, update, upgrade, status, list, global, hybrid,\n"
                 b"  cache, bootstrap, shell-init, ignore-mode, agents.\n"),
            ]
            for old_part, new_part in root_replacements:
                assert expected_stdout.count(old_part) >= 1, old_part
                expected_stdout = expected_stdout.replace(old_part, new_part)
        released = CLIOutput(
            exit_code=released.exit_code, stdout=expected_stdout,
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug in {"install-help", "upgrade-help"}:
        old_exit = b"  0 success, 1 one or more projects/skills failed, 2 config error, 3 lock contention.\n"
        new_exit = b"  0 success, 1 one or more projects/skills failed, 2 usage/config error, 3 policy/audit refusal, 4 lock contention, 5 state drift.\n"
        assert released.stdout.count(old_exit) == 1
        out_bytes = released.stdout.replace(old_exit, new_exit)
        if slug == "install-help":
            old = b"Apply Skillfile.json using local refs. Missing git URL sources are cloned.\n"
            new = b"Apply Skillfile.json using local refs (alias for 'csk project install').\n"
            assert out_bytes.count(old) == 1
            out_bytes = out_bytes.replace(old, new)
        released = CLIOutput(
            exit_code=released.exit_code, stdout=out_bytes,
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "update-help":
        old = b"  0 all repos fetched, 1 one or more fetches failed, 2 config error, 3 lock contention.\n"
        new = b"  0 all repos fetched, 1 one or more fetches failed, 2 usage error, 3 policy/config error, 4 lock contention, 5 state drift.\n"
        assert released.stdout.count(old) == 1
        released = CLIOutput(
            exit_code=released.exit_code, stdout=released.stdout.replace(old, new),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "gc-help":
        old_usage = b"usage: csk gc [-h]\n"
        new_usage = b"usage: csk gc [-h] [--dry-run] [--json]\n"
        old_opt = b"  -h, --help  show this help message and exit\n"
        new_opt = (
            b"  -h, --help  show this help message and exit\n"
            b"  --dry-run   show what would be collected without writing\n"
            b"  --json      print machine-readable JSON\n"
        )
        assert released.stdout.count(old_usage) == 1 and released.stdout.count(old_opt) == 1
        released = CLIOutput(
            exit_code=released.exit_code,
            stdout=released.stdout.replace(old_usage, new_usage).replace(old_opt, new_opt),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "add-help":
        old_open = b"(--tag TAG"
        old_close = b"--revision REVISION)"
        assert released.stdout.count(old_open) == 1 and released.stdout.count(old_close) == 1
        released = CLIOutput(
            exit_code=released.exit_code,
            stdout=released.stdout.replace(old_open, b"[--tag TAG").replace(old_close, b"--revision REVISION]"),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "skill-help":
        old = (
            b"usage: csk skill [-h] {check} ...\n\n"
            b"positional arguments:\n"
            b"  {check}\n"
            b"    check     Validate one skill directory without requiring csk config.\n\n"
            b"options:\n"
            b"  -h, --help  show this help message and exit\n"
        )
        new = (
            b"usage: csk skill [-h] {check,add} ...\n\n"
            b"positional arguments:\n"
            b"  {check,add}\n"
            b"    check      Validate one skill directory without requiring csk config.\n"
            b"    add        Add a skill declaration (supporting <catalog>/<skill> short\n"
            b"               names).\n\n"
            b"options:\n"
            b"  -h, --help   show this help message and exit\n"
        )
        assert released.stdout == old
        released = CLIOutput(
            exit_code=released.exit_code, stdout=new,
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "project-help":
        old = (
            b"usage: csk project [-h] {add,resolve} ...\n\n"
            b"positional arguments:\n"
            b"  {add,resolve}\n"
            b"    add          Add project to global config and create Skillfile.json if\n"
            b"                 missing.\n"
            b"    resolve      Resolve a project alias/path without installing.\n\n"
            b"options:\n"
            b"  -h, --help     show this help message and exit\n"
        )
        # The choices list with ",set" fills the 80-column usage line. argparse
        # in Python 3.12 and older wraps the trailing "..." onto its own line;
        # 3.13 keeps it beside the choices.
        usage_choices = (
            b"                   {init,add,install,update,status,remove,set,trust,resolve}\n"
            b"                   ...\n\n"
            if sys.version_info < (3, 13)
            else b"                   {init,add,install,update,status,remove,set,trust,resolve} ...\n\n"
        )
        new = (
            b"usage: csk project [-h]\n"
            + usage_choices
            + b"positional arguments:\n"
            b"  {init,add,install,update,status,remove,set,trust,resolve}\n"
            b"    init                Create project Skillfile.json and local Git exclude\n"
            b"                        block.\n"
            b"    add                 Add project to global config and create Skillfile.json\n"
            b"                        if missing.\n"
            b"    install             Apply Skillfile.json using local refs. Missing git URL\n"
            b"                        sources are cloned.\n"
            b"    update              Fetch all local skill repositories under skills_root.\n"
            b"    status              Show manifest vs installed state.\n"
            b"    remove              Remove a registered project from global config without\n"
            b"                        deleting checkout files.\n"
            b"    set                 Update machine-local profile, harness, or model-route\n"
            b"                        bindings for a registered project.\n"
            b"    trust               Manage workspace trust grants for project paths.\n"
            b"    resolve             Resolve a project alias/path without installing.\n\n"
            b"options:\n"
            b"  -h, --help            show this help message and exit\n"
        )
        assert released.stdout == old
        released = CLIOutput(
            exit_code=released.exit_code, stdout=new,
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "config-help":
        old_usage = b"usage: csk config [-h] {show,build-ssh,build-https} ...\n"
        new_usage = (
            b"usage: csk config [-h]\n"
            b"                  {get,set,unset,effective,show,build-ssh,build-https} ...\n"
        )
        old_pos = b"  {show,build-ssh,build-https}\n"
        new_pos = (
            b"  {get,set,unset,effective,show,build-ssh,build-https}\n"
            b"    get                 Read one effective configuration value (read-only).\n"
            b"    set                 Set one configuration value.\n"
            b"    unset               Remove one user configuration value.\n"
            b"    effective           Show effective configuration values and their\n"
            b"                        provenance (read-only).\n"
        )
        assert released.stdout.count(old_usage) == 1 and released.stdout.count(old_pos) == 1
        released = CLIOutput(
            exit_code=released.exit_code,
            stdout=released.stdout.replace(old_usage, new_usage).replace(old_pos, new_pos),
            stderr=released.stderr, version=released.version,
            terminal_width=released.terminal_width,
        )
    if slug == "global-list":
        assert released.exit_code == 2
        assert released.stderr.startswith(b"error: Global Skillfile not found:")
        released = CLIOutput(
            exit_code=3, stdout=released.stdout,
            stderr=released.stderr.replace(b"error: ", b"install_refused: ", 1),
            version=released.version, terminal_width=released.terminal_width,
        )
    if slug in {"status-alias", "status-bare", "status-all", "status-check", "status-json", "config-show", "audit-alias"}:
        stdout = released.stdout
        if slug == "status-json":
            stdout = _posture_expected_json(stdout)
        elif slug.startswith("status-"):
            stdout = _POSTURE_TEXT + stdout
        released = CLIOutput(
            exit_code=released.exit_code, stdout=stdout, stderr=_POSTURE_WARNING + released.stderr,
            version=released.version, terminal_width=released.terminal_width,
        )
    if slug == "init-empty":
        # Outside-Git init now refuses without writing either policy or manifest;
        # assert the old baseline too so the exception cannot hide other drift.
        assert released.exit_code == 0
        assert _normalize(tokenize_output(released.stdout, root=str(released_root), version=released.version)) == (
            b"Initialized CocoaSkill project at {{GOLDEN_ROOT}}/emptydir\n"
        )
        assert released.stderr == (
            b"csk init: WARNING - target is not inside a git repository\n"
            b"  Skillfile.json and .gitignore have been written.\n"
            b"  The .gitignore block has no effect until this directory becomes a git repository.\n"
            b"  Run 'git init' here if you intend to track it.\n"
        )
        assert not (candidate_root / "emptydir" / "Skillfile.json").exists()
        assert not (candidate_root / "emptydir" / ".gitignore").exists()
        released = CLIOutput(
            exit_code=3, stdout=b"",
            stderr=b"manifest_invalid: A git repository is required for csk init\n",
            version=released.version, terminal_width=released.terminal_width,
        )

    assert candidate.exit_code == released.exit_code
    assert _normalize(
        tokenize_output(
            candidate.stdout, root=str(candidate_root), version=candidate.version
        )
    ) == _normalize(
        tokenize_output(released.stdout, root=str(released_root), version=released.version)
    ), f"{slug}: released CLI stdout differs"
    assert _normalize(
        tokenize_output(
            candidate.stderr, root=str(candidate_root), version=candidate.version
        )
    ) == _normalize(
        tokenize_output(released.stderr, root=str(released_root), version=released.version)
    )


def _audit_help_fixture(tmp_path: Path) -> Path:
    # Help never examines Git state, so its replay needs only the config
    # paths that the shared capture helper repoints. Other replay cases
    # retain their full released Git fixture.
    root = tmp_path / "audit-help-pristine"
    (root / "home").mkdir(parents=True)
    (root / "home" / "config.json").write_text(json.dumps({
        "schema_version": 1, "skills_root": (root / "skills").as_posix(),
        "projects": {"demo": {"path": (root / "project").as_posix()}},
    }), encoding="utf-8")
    return root


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only agent help delta")
@pytest.mark.parametrize("slug", ["install-help", "upgrade-help"])
def test_windows_agent_help_comparison_rejects_unrelated_drift(
    tmp_path, released_v1_source, monkeypatch, slug,
) -> None:
    # The nearby real golden cases admit the intended pipe wording. Changing
    # the identity option must still fail the exact released stdout comparison.
    original = _run_command_copy

    def changed_help(source_root, command_slug, **kwargs):
        output, root = original(source_root, command_slug, **kwargs)
        if kwargs["label"] == "candidate":
            old = b"SSH identity for private build repositories"
            assert output.stdout.count(old) == 1
            output = CLIOutput(
                exit_code=output.exit_code,
                stdout=output.stdout.replace(old, b"Wrong identity description"),
                stderr=output.stderr, version=output.version,
                terminal_width=output.terminal_width,
            )
        return output, root

    monkeypatch.setattr(sys.modules[__name__], "_run_command_copy", changed_help)
    with pytest.raises(AssertionError, match=f"{slug}: released CLI stdout differs"):
        test_cli_v1_golden_byte_identical(
            slug, _audit_help_fixture(tmp_path), released_v1_source, tmp_path,
        )


def test_audit_help_uses_safe_token_sources(tmp_path, released_v1_source) -> None:
    test_cli_v1_golden_byte_identical(
        "audit-help", _audit_help_fixture(tmp_path), released_v1_source, tmp_path,
    )


def test_audit_help_comparison_rejects_unrelated_drift(tmp_path, released_v1_source, monkeypatch) -> None:
    mutant_root = tmp_path / "mutant-project"
    shutil.copytree(PROJECT_ROOT / "src", mutant_root / "src")
    source = mutant_root / "src" / "csk" / "cli.py"
    text = source.read_text(encoding="utf-8")
    before = 'help="required reason for --allow"'
    assert text.count(before) == 1
    source.write_text(text.replace(before, 'help="required reason for --allowx"'), encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "PROJECT_ROOT", mutant_root)
    with pytest.raises(AssertionError):
        test_cli_v1_golden_byte_identical(
            "audit-help", _audit_help_fixture(tmp_path), released_v1_source, tmp_path,
        )


# The narrow skill-check-help exception must still detect an unrelated changed option.
def test_skill_check_help_comparison_rejects_unrelated_drift(
    tmp_path, released_v1_source, monkeypatch,
) -> None:
    mutant_root = tmp_path / "mutant-project"
    shutil.copytree(PROJECT_ROOT / "src", mutant_root / "src")
    source = mutant_root / "src" / "csk" / "cli.py"
    text = source.read_text(encoding="utf-8")
    before = 'help="selected locale to validate"'
    assert text.count(before) == 1
    source.write_text(text.replace(before, 'help="different locale help"'), encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "PROJECT_ROOT", mutant_root)
    with pytest.raises(AssertionError):
        test_cli_v1_golden_byte_identical(
            "skill-check-help", _audit_help_fixture(tmp_path), released_v1_source, tmp_path,
        )


# The narrow init-help exception must still detect an unrelated changed option.
def test_init_help_comparison_rejects_unrelated_drift(tmp_path, released_v1_source, monkeypatch) -> None:
    mutant_root = tmp_path / "mutant-project"
    shutil.copytree(PROJECT_ROOT / "src", mutant_root / "src")
    source = mutant_root / "src" / "csk" / "cli.py"
    text = source.read_text(encoding="utf-8")
    before = 'help="project.alias to write into Skillfile.json"'
    assert text.count(before) == 1
    source.write_text(text.replace(before, 'help="different alias help"'), encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "PROJECT_ROOT", mutant_root)
    with pytest.raises(AssertionError):
        test_cli_v1_golden_byte_identical(
            "init-help", _audit_help_fixture(tmp_path), released_v1_source, tmp_path,
        )


# Separator normalization of the released init baseline permits Windows paths,
# while an unrelated changed message must still fail that exact comparison.
def test_init_empty_baseline_rejects_unrelated_drift(
    tmp_path, pristine_root, released_v1_source, monkeypatch,
) -> None:
    original = _run_command_copy

    def changed_message(source_root, command_slug, **kwargs):
        output, root = original(source_root, command_slug, **kwargs)
        if kwargs["label"] == "released":
            assert output.stdout.count(b"Initialized") == 1
            output = CLIOutput(
                exit_code=output.exit_code,
                stdout=output.stdout.replace(b"Initialized", b"Changed"),
                stderr=output.stderr, version=output.version,
                terminal_width=output.terminal_width,
            )
        return output, root

    monkeypatch.setattr(sys.modules[__name__], "_run_command_copy", changed_message)
    with pytest.raises(AssertionError):
        test_cli_v1_golden_byte_identical(
            "init-empty", pristine_root, released_v1_source, tmp_path,
        )


def test_golden_fixture_inventory_is_complete() -> None:
    slugs = sorted(command.slug for command in COMMITTED_COMMANDS)
    assert slugs, "the golden command matrix must not be empty"
    for slug in slugs:
        for suffix in (".stdout", ".stderr", ".exit"):
            assert (GOLDEN_DIR / f"{slug}{suffix}").exists(), slug
    assert EXPECTED_GOLDEN_COMMIT == "ac840828d947d0559b9dd18dcc783bc422a4b341"


def test_base_run_env_pins_terminal_width(tmp_path: Path) -> None:
    assert base_run_env(tmp_path)["COLUMNS"] == PINNED_COLUMNS


@pytest.mark.parametrize(
    "ambient_columns",
    [None, "80", "200"],
    ids=["unset", "same-as-pin", "wide-terminal"],
)
def test_golden_cli_uses_pinned_width_despite_ambient_columns(
    ambient_columns: str | None,
    pristine_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if ambient_columns is None:
        monkeypatch.delenv("COLUMNS", raising=False)
    else:
        monkeypatch.setenv("COLUMNS", ambient_columns)

    result, _ = _run_command_copy(
        PROJECT_ROOT / "src",
        "bare",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="ambient-width",
    )
    assert result.terminal_width == int(PINNED_COLUMNS)


def test_cli_run_observes_pinned_terminal_width(
    pristine_root: Path, tmp_path: Path
) -> None:
    result, _ = _run_command_copy(
        PROJECT_ROOT / "src",
        "bare",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="pinned-width",
    )
    assert result.terminal_width == int(PINNED_COLUMNS)


def test_cli_capture_keeps_lf_bytes_on_every_platform(
    pristine_root: Path, tmp_path: Path
) -> None:
    result, _ = _run_command_copy(
        PROJECT_ROOT / "src",
        "bare",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="line-ending",
    )
    assert result.exit_code == 0
    assert b"\n" in result.stdout
    assert b"\r" not in result.stdout


def test_cli_capture_pins_lf_with_a_windows_default_text_stream(
    pristine_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The capture stream explicitly uses LF even if ambient text defaults to CRLF."""
    sitecustomize_dir = tmp_path / "windows-text-default"
    sitecustomize_dir.mkdir()
    (sitecustomize_dir / "sitecustomize.py").write_text(
        "import io\n"
        "_StringIO = io.StringIO\n"
        "class WindowsDefaultStringIO(_StringIO):\n"
        "    def __init__(self, initial_value='', newline='\\r\\n'):\n"
        "        super().__init__(initial_value, newline=newline)\n"
        "io.StringIO = WindowsDefaultStringIO\n",
        encoding="utf-8",
        newline="\n",
    )
    monkeypatch.setenv("PYTHONPATH", str(sitecustomize_dir))

    result, _ = _run_command_copy(
        PROJECT_ROOT / "src",
        "bare",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="windows-newline-default",
    )

    assert result.exit_code == 0
    assert b"\n" in result.stdout
    assert b"\r" not in result.stdout
    assert b"\r" not in result.stderr


def test_fixture_text_inputs_keep_lf_bytes(pristine_root: Path) -> None:
    fixture_files = (
        pristine_root / "home" / "config.json",
        pristine_root / "project" / ".gitignore",
        pristine_root / "project" / "Skillfile.json",
        pristine_root / "skilldir" / "SKILL.md",
        pristine_root / "skills" / "demo-skill" / "SKILL.md",
    )
    for path in fixture_files:
        assert b"\r" not in path.read_bytes(), path


def test_repoint_run_copy_rewrites_paths_to_the_run_directory(tmp_path: Path) -> None:
    pristine_root = Path(os.path.realpath(tmp_path / "pristine"))
    build_pristine_fixture(pristine_root)
    run_root = Path(os.path.realpath(tmp_path / "run"))
    shutil.copytree(pristine_root, run_root, symlinks=True)

    repoint_run_copy(run_root, pristine_root)

    config = json.loads((run_root / "home" / "config.json").read_text(encoding="utf-8"))
    assert config["skills_root"] == (run_root / "skills").as_posix()
    assert config["projects"]["demo"]["path"] == (run_root / "project").as_posix()


def test_repoint_config_paths_handles_windows_json_paths() -> None:
    config: dict[str, Any] = {
        "skills_root": "D:/a/pristine/skills",
        "projects": {"demo": {"path": "D:/a/pristine/project"}},
    }
    repoint_config_paths(
        config,
        PureWindowsPath("D:/a/pristine"),
        PureWindowsPath("D:/b/run"),
    )
    assert config["skills_root"] == "D:/b/run/skills"
    assert config["projects"]["demo"]["path"] == "D:/b/run/project"


def test_status_json_tokenizes_windows_roots_without_rewriting_escapes() -> None:
    root = r"D:\a\candidate"
    payload = json.dumps(
        {
            "native": root + r"\project\Skillfile.json",
            "posix": root.replace("\\", "/") + "/project/Skillfile.json",
        },
        sort_keys=True,
    ).encode("utf-8")

    tokenized = tokenize_output(payload, root=root, version="1.0.0")
    normalized = _normalize(tokenized, separator="\\")

    assert json.loads(normalized) == {
        "native": "{{GOLDEN_ROOT}}\\project\\Skillfile.json",
        "posix": "{{GOLDEN_ROOT}}/project/Skillfile.json",
    }
    assert b"//project" not in normalized
    assert _normalize(b"Wrote D:\\a\\candidate", separator="\\") == (
        b"Wrote D:/a/candidate"
    )


def test_status_json_golden_rejects_one_byte_product_drift_at_alternate_width(
    pristine_root: Path,
    released_v1_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real alias-byte change fails the named gate on Python 3.14/width 120."""
    mutant_project_root = tmp_path / "mutant-project"
    mutant_source = mutant_project_root / "src"
    shutil.copytree(PROJECT_ROOT / "src", mutant_source)
    status_source = mutant_source / "csk" / "status.py"
    original = status_source.read_bytes()
    needle = b'"alias": project.alias,'
    replacement = b'"alias": project.alias + "x",'
    assert original.count(needle) == 1
    status_source.write_bytes(original.replace(needle, replacement, 1))

    # Exercise the same shared environment seam at a width other than its
    # normal 80-column setting. Candidate and released children both receive
    # this width; the one-byte behavior change remains visible to the gate.
    monkeypatch.setattr(golden_support, "PINNED_COLUMNS", "120")
    monkeypatch.setattr(sys.modules[__name__], "PROJECT_ROOT", mutant_project_root)

    candidate, candidate_root = _run_command_copy(
        mutant_source,
        "status-json",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="one-byte-mutant",
    )
    released, released_root = _run_command_copy(
        released_v1_source,
        "status-json",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="one-byte-reference",
    )
    assert candidate.terminal_width == 120
    assert released.terminal_width == 120
    candidate_bytes = _normalize(
        tokenize_output(
            candidate.stdout, root=str(candidate_root), version=candidate.version
        )
    )
    released_bytes = _normalize(
        tokenize_output(
            released.stdout, root=str(released_root), version=released.version
        )
    )
    released_bytes = _posture_expected_json(released_bytes)
    assert len(candidate_bytes) == len(released_bytes) + 1
    assert candidate_bytes == released_bytes.replace(
        b'"alias": "demo"', b'"alias": "demox"', 1
    )

    with pytest.raises(AssertionError):
        test_cli_v1_golden_byte_identical(
            "status-json",
            pristine_root,
            released_v1_source,
            tmp_path,
        )


def test_audit_alias_does_not_observe_add_skill_from_another_case(
    pristine_root: Path, tmp_path: Path
) -> None:
    added, _ = _run_command_copy(
        PROJECT_ROOT / "src",
        "add-skill",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="add-first",
    )
    assert added.exit_code == 0
    assert "extra-skill" not in (pristine_root / "project" / "Skillfile.json").read_text(
        encoding="utf-8"
    )

    audited, audit_root = _run_command_copy(
        PROJECT_ROOT / "src",
        "audit-alias",
        pristine_root=pristine_root,
        tmp_path=tmp_path,
        label="audit-next",
    )
    expected_content = b"demo: demo-skill tag v1.0.0 b94019b allow (0 finding(s))"
    assert tokenize_output(
        audited.stdout.removesuffix(b"\n").removesuffix(b"\r"),
        root=str(audit_root),
        version=audited.version,
    ) == expected_content
    assert audited.stdout == expected_content + b"\n"
    assert audited.stdout.endswith(b"\n")
    assert b"\r" not in audited.stdout
    assert audited.stdout[:-1] == (
        b"demo: demo-skill tag v1.0.0 b94019b allow (0 finding(s))"
    )
    assert b"extra-skill" not in audited.stdout
