from __future__ import annotations

import base64
import os
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path


_HOOK_FILENAMES = {
    "zsh": "csk.zsh",
    "bash": "csk.bash",
    "powershell": "csk.ps1",
}


def detect_shell(
    *,
    env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> str:
    """Return the best supported shell for the current process environment."""
    values = os.environ if env is None else env
    configured = values.get("SHELL", "").strip().replace("\\", "/")
    name = configured.rsplit("/", 1)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in {"zsh", "bash"}:
        # SHELL wins on Windows too so Git Bash keeps its POSIX hook.
        return name

    effective_platform = platform_name or ("windows" if os.name == "nt" else "posix")
    if effective_platform == "windows" or values.get("PSModulePath"):
        return "powershell"
    # Preserve the historical, portable fallback for containers and minimal CI.
    return "bash"


def shell_init(shell: str, *, include_global: bool = True, revision: str = "A-warning") -> str:
    if revision not in {"A-warning", "B-enforcing"}:
        raise ValueError("unsupported shell hook revision")
    if shell in {"zsh", "bash"}:
        return _posix_hook(include_global=include_global, revision=revision)
    if shell == "powershell":
        return _powershell_hook(include_global=include_global, revision=revision)
    raise ValueError(f"Unsupported shell: {shell}")


def install_shell_hook(shell: str, csk_home: Path, *, include_global: bool = True) -> Path:
    try:
        filename = _HOOK_FILENAMES[shell]
    except KeyError as exc:
        raise ValueError(f"Unsupported shell: {shell}") from exc
    hooks_dir = csk_home / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    target = hooks_dir / filename
    fd, temporary_name = tempfile.mkstemp(prefix=f".{filename}.", dir=hooks_dir)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(shell_init(shell, include_global=include_global))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return target


def source_command(shell: str, hook_path: Path) -> str:
    value = str(hook_path)
    if shell == "powershell":
        return ". " + powershell_word(value)
    if shell in {"zsh", "bash"}:
        from .terminal import shell_word, terminal_text

        if terminal_text(value) != value:
            return ". " + shell_word(value)
        return ". '" + value.replace("'", "'\"'\"'") + "'"
    raise ValueError(f"Unsupported shell: {shell}")


def powershell_word(value: str) -> str:
    from .terminal import terminal_text

    # PowerShell also interprets typographic quotation marks as delimiters.
    if terminal_text(value) != value or any(c in value for c in "‘’‚‛“”„‟"):
        encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
        return f"([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))"
    return "'" + value.replace("'", "''") + "'"


def _stable_interpreter(executable: Path) -> Path:
    """Prefer a Homebrew ``opt`` alias over the versioned keg in ``Cellar``.

    The keg path disappears after ``brew upgrade`` and ``brew cleanup``; the
    ``opt`` link follows the linked keg. The alias is used only while it points
    at the keg that runs now and reaches an executable interpreter.
    """
    parts = executable.parts
    for index in range(len(parts) - 3):
        if parts[index] != "Cellar":
            continue
        keg = Path(*parts[: index + 3])
        alias = Path(*parts[:index], "opt", parts[index + 1])
        candidate = alias.joinpath(*parts[index + 3:])
        try:
            if alias.resolve(strict=True) == keg.resolve(strict=True) and os.access(candidate, os.X_OK):
                return candidate
        except (OSError, RuntimeError):
            pass
        break
    return executable


def _site_installed(package_root: Path) -> bool:
    """Whether an isolated (-I) interpreter imports this package by name."""
    import site

    try:
        roots = {Path(entry).resolve() for entry in site.getsitepackages()}
    except AttributeError:
        return False
    return package_root.resolve() in roots


def _reader_argv() -> list[str | Path]:
    interpreter = _stable_interpreter(Path(sys.executable).absolute())
    package_root = Path(__file__).resolve().parent.parent
    if _site_installed(package_root):
        # -I implies -P (Python 3.11+): neither the working directory nor
        # PYTHONPATH can supply the module. The versioned site-packages path is
        # never embedded, so a package upgrade keeps the cached hook working.
        return [interpreter, "-I", "-m", "csk.shell_hook_reader"]
    # Editable and user-site installs live outside the isolated search path.
    return [interpreter, "-I", package_root / "csk" / "shell_hook_reader.py"]


def _reader(shell: str) -> str:
    # Paths are quoted for the target shell; the fixed option words need none.
    argv = _reader_argv()
    if shell == "powershell":
        return " ".join(powershell_word(str(item)) if isinstance(item, Path) else item for item in argv)
    from .terminal import shell_word
    return " ".join(shell_word(item.as_posix()) if isinstance(item, Path) else item for item in argv)


# Git for Windows and Cygwin both ship cygpath here. Calling it by this path
# keeps the conversion independent of PATH.
_CYGPATH = "/usr/bin/cygpath"


def _native_windows_reader() -> bool:
    """Whether the trust reader this hook starts is a native Windows program."""
    return os.name == "nt"


def _posix_reader_path() -> tuple[str, str]:
    """Return the extra local, and the statements that set the reader's path.

    Git Bash and Cygwin name files like /d/project, which a native Windows
    reader cannot open. Their automatic argument conversion skips some names
    (one with a semicolon, for example), so the hook converts the path with
    cygpath itself. The shell still sources the file by its own path, as before.
    """
    if not _native_windows_reader():
        return "", ""
    from .terminal import shell_word

    return " _csk_reader_path", f'''    _csk_reader_path="$env_file"
    case "${{OSTYPE:-}}" in
      msys*|cygwin*)
        _csk_reader_path="$({shell_word(_CYGPATH)} -w "$env_file" 2>/dev/null)" || _csk_reader_path=
        [ -n "$_csk_reader_path" ] || _csk_reader_path="$env_file" ;;
    esac
'''


def _posix_hook(*, include_global: bool, revision: str) -> str:
    global_part = r'''
_csk_global_env_file() {
  local cfg="${CSK_CONFIG:-$HOME/.cocoaskills/config.json}"
  local home_dir
  case "$cfg" in
    [A-Za-z]:\\*|[A-Za-z]:/*) cfg="${cfg//\\//}" ;;
  esac
  home_dir="${cfg%/*}"
  if [ "$home_dir" = "$cfg" ]; then
    home_dir="."
  elif [ -z "$home_dir" ]; then
    home_dir="/"
  fi
  if [ -f "$home_dir/global/env.sh" ]; then
    printf '%s/global/env.sh\n' "$home_dir"
  fi
}

_csk_source_global_env() {
  local global_env
  global_env="$(_csk_global_env_file 2>/dev/null || true)"
  if [ -n "$global_env" ] && [ "$CSK_ACTIVE_GLOBAL_ENV" != "$global_env" ]; then
    . "$global_env"
    CSK_ACTIVE_GLOBAL_ENV="$global_env"
    export CSK_ACTIVE_GLOBAL_ENV
  fi
}
''' if include_global else ""
    source_global = "  _csk_source_global_env\n" if include_global else ""
    reader_local, reader_path = _posix_reader_path()
    reader_argument = '"$_csk_reader_path"' if reader_path else '"$env_file"'
    return f'''# CocoaSkill shell hook
{global_part}
_csk_find_env() {{
  local dir="${{PWD:-}}"
  case "$dir" in
    /*) ;;
    *) return 1 ;;
  esac
  while :; do
    if [ -f "$dir/.agents/env.sh" ]; then
      printf '%s/.agents/env.sh\\n' "$dir"
      return 0
    fi
    if [ "$dir" = "/" ]; then
      break
    fi
    dir="${{dir%/*}}"
    if [ -z "$dir" ]; then
      dir="/"
    fi
  done
  return 1
}}

_csk_auto_env() {{
  local env_file
{source_global}  if [ "${{CSK_AUTO_ENV:-1}}" = "0" ]; then
    if [ -n "$CSK_ACTIVE_ENV" ]; then
      PATH="$CSK_OLD_PATH"
      export PATH
      unset CSK_ACTIVE_ENV
      unset CSK_OLD_PATH
    fi
    return 0
  fi
  env_file="$(_csk_find_env 2>/dev/null || true)"
  if [ -n "$CSK_ACTIVE_ENV" ] && [ "$CSK_ACTIVE_ENV" != "$env_file" ]; then
    PATH="$CSK_OLD_PATH"
    export PATH
    unset CSK_ACTIVE_ENV
    unset CSK_OLD_PATH
  fi
  if [ -n "$env_file" ] && [ "$CSK_ACTIVE_ENV" != "$env_file" ]; then
    local _csk_packet _csk_key _csk_action _csk_notice _csk_bytes _csk_seen{reader_local}
{reader_path}    _csk_packet="$({_reader("posix")} posix {revision} {reader_argument} 2>/dev/null)" || _csk_packet=
    _csk_key=${{_csk_packet%%$'\\n'*}}; _csk_packet=${{_csk_packet#*$'\\n'}}
    _csk_action=${{_csk_packet%%$'\\n'*}}; _csk_packet=${{_csk_packet#*$'\\n'}}
    _csk_notice=${{_csk_packet%%$'\\n'*}}; _csk_packet=${{_csk_packet#*$'\\n'}}
    _csk_bytes=${{_csk_packet%.}}
    case "$_csk_action:$_csk_packet" in
      skip:*.|legacy:*.|eval:*.|root-prepend:*.|root-append:*.) ;;
      *)
        # The trust check did not run (for example a removed interpreter), so
        # the file is unapproved. Revision A still sources it by path.
        _csk_key="path:$env_file"
        _csk_action={"legacy" if revision == "A-warning" else "skip"}
        case "$env_file" in
          *[[:cntrl:]]*) _csk_notice="$(printf '%q' "$env_file")" ;;
          *) _csk_notice="$env_file" ;;
        esac
        _csk_notice="csk: shell_hook_env_unapproved: $_csk_notice. Run csk hook approve $(printf '%q' "$env_file") (the trust check could not run; rerun csk shell-init --install)" ;;
    esac
    if [ -n "$_csk_notice" ]; then
      for _csk_seen in ${{_csk_warned_keys[@]+"${{_csk_warned_keys[@]}}"}}; do
        [ "$_csk_seen" != "$_csk_key" ] || {{ _csk_notice=; break; }}
      done
      if [ -n "$_csk_notice" ]; then
        printf '%s\\n' "$_csk_notice" >&2
        _csk_warned_keys+=("$_csk_key")
      fi
    fi
    [ "$_csk_action" != skip ] || return 0
    CSK_OLD_PATH="$PATH"
    export CSK_OLD_PATH
    # Mark the environment active before sourcing it. zsh runs chpwd hooks for
    # a cd inside env.sh command substitutions, so setting this afterwards can
    # recursively source the same file.
    CSK_ACTIVE_ENV="$env_file"
    export CSK_ACTIVE_ENV
    case "$_csk_action" in
      legacy) . "$env_file" ;;
      eval) builtin eval "$_csk_bytes" ;;
      root-prepend|root-append)
        CSK_PROJECT_ROOT="$(cd "${{env_file%/*}}/.." && pwd)"
        export CSK_PROJECT_ROOT
        if [ "$_csk_action" = root-prepend ]; then
          export PATH="$CSK_PROJECT_ROOT/.agents/bin:$PATH"
        else
          export PATH="${{PATH:+$PATH:}}$CSK_PROJECT_ROOT/.agents/bin"
        fi ;;
    esac
  fi
}}

case "${{ZSH_VERSION:+zsh}}" in
  zsh)
    autoload -Uz add-zsh-hook 2>/dev/null || true
    add-zsh-hook -d chpwd _csk_auto_env 2>/dev/null || true
    add-zsh-hook chpwd _csk_auto_env 2>/dev/null || true
    add-zsh-hook -d precmd _csk_auto_env 2>/dev/null || true
    add-zsh-hook precmd _csk_auto_env 2>/dev/null || true
    ;;
esac
case ";${{PROMPT_COMMAND:-}};" in
  *";_csk_auto_env;"*) ;;
  *) PROMPT_COMMAND="_csk_auto_env${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}" ;;
esac
_csk_auto_env
'''


def _powershell_hook(*, include_global: bool, revision: str) -> str:
    global_part = r'''
function Get-CskGlobalEnvFile {
  $cfg = if ($env:CSK_CONFIG) { $env:CSK_CONFIG } else { Join-Path $HOME ".cocoaskills/config.json" }
  $homeDir = Split-Path -Parent $cfg
  $candidate = Join-Path $homeDir "global/env.ps1"
  if (Test-Path $candidate) { return $candidate }
  return $null
}

function Invoke-CskGlobalEnv {
  $globalEnv = Get-CskGlobalEnvFile
  if ($globalEnv -and $env:CSK_ACTIVE_GLOBAL_ENV -ne $globalEnv) {
    . $globalEnv
    $env:CSK_ACTIVE_GLOBAL_ENV = $globalEnv
  }
}
''' if include_global else ""
    source_global = "  Invoke-CskGlobalEnv\n" if include_global else ""
    return f'''# CocoaSkill shell hook
{global_part}
function Invoke-CskAutoEnv {{
{source_global}  if ($env:CSK_AUTO_ENV -eq "0") {{
    if ($env:CSK_ACTIVE_ENV) {{
      $env:PATH = $env:CSK_OLD_PATH
      Remove-Item Env:\\CSK_ACTIVE_ENV -ErrorAction SilentlyContinue
      Remove-Item Env:\\CSK_OLD_PATH -ErrorAction SilentlyContinue
    }}
    return
  }}
  $dir = Get-Location
  $envFile = $null
  while ($dir) {{
    $candidate = Join-Path $dir ".agents/env.ps1"
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {{ $envFile = $candidate; break }}
    $parent = Split-Path -Parent $dir
    if ($parent -eq $dir) {{ break }}
    $dir = $parent
  }}
  if ($env:CSK_ACTIVE_ENV -and $env:CSK_ACTIVE_ENV -ne $envFile) {{
    $env:PATH = $env:CSK_OLD_PATH
    Remove-Item Env:\\CSK_ACTIVE_ENV -ErrorAction SilentlyContinue
    Remove-Item Env:\\CSK_OLD_PATH -ErrorAction SilentlyContinue
  }}
  if ($envFile -and $env:CSK_ACTIVE_ENV -ne $envFile) {{
    $packet = $null
    try {{
      $packetText = & {_reader("powershell")} powershell {revision} $envFile 2>$null
      if ($LASTEXITCODE -eq 0) {{
        $packet = Microsoft.PowerShell.Utility\\ConvertFrom-Json -InputObject ([string]::Join("`n", @($packetText)))
      }}
    }} catch {{
      $packet = $null
    }}
    if ($null -eq $packet -or @('skip', 'legacy', 'eval', 'root-prepend-windows', 'root-append-windows', 'root-append') -notcontains $packet.action) {{
      # The trust check did not run (for example a removed interpreter), so
      # the file is unapproved. Revision A still sources it by path.
      if ($envFile -match '[\\p{{C}}\\u2018-\\u201F]') {{
        $word = "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($envFile)) + "')))"
      }} else {{
        $word = "'" + $envFile.Replace("'", "''") + "'"
      }}
      $shown = [regex]::Replace($envFile, '\\p{{C}}', {{ param($m) '\\u{{0:x4}}' -f [int][char]$m.Value }})
      $packet = [pscustomobject]@{{
        key = "path:$envFile"; action = '{"legacy" if revision == "A-warning" else "skip"}'; data = ''
        notice = "csk: shell_hook_env_unapproved: $shown. Run csk hook approve $word (the trust check could not run; rerun csk shell-init --install)"
      }}
    }}
    if ($packet.notice) {{
      if ($null -eq $global:CskHookWarnedPaths) {{ $global:CskHookWarnedPaths = @{{}} }}
      if (-not $global:CskHookWarnedPaths.ContainsKey($packet.key)) {{
        [Console]::Error.WriteLine($packet.notice)
        $global:CskHookWarnedPaths[$packet.key] = $true
      }}
    }}
    if ($packet.action -eq 'skip') {{ return }}
    $env:CSK_OLD_PATH = $env:PATH
    $env:CSK_ACTIVE_ENV = $envFile
    if ($packet.action -eq 'legacy') {{
      . $envFile
    }} elseif ($packet.action -eq 'eval') {{
      try {{
        $stream = [IO.MemoryStream]::new([Convert]::FromBase64String($packet.data))
        # PowerShell's own script decoding: a byte order mark wins, otherwise
        # UTF-8 on PowerShell 7 and the ANSI code page on Windows PowerShell.
        $decoder = [IO.StreamReader]::new($stream, [Text.Encoding]::Default, $true)
        try {{ $source = $decoder.ReadToEnd() }} finally {{ $decoder.Dispose() }}
        $tokens = $null; $parseErrors = $null
        $tree = [Management.Automation.Language.Parser]::ParseInput($source, $envFile, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors) {{ throw $parseErrors[0].Message }}
        . ($tree.GetScriptBlock())
      }} catch {{
        [Console]::Error.WriteLine("csk: $envFile`: $_")
      }}
    }} else {{
      $agents = [IO.Path]::GetDirectoryName($envFile)
      $root = [IO.Path]::GetDirectoryName($agents)
      $env:CSK_PROJECT_ROOT = $root
      if ($packet.action -eq 'root-append') {{
        $bin = [IO.Path]::Combine($agents, 'bin')
        if ($env:PATH) {{ $env:PATH += [IO.Path]::PathSeparator + $bin }} else {{ $env:PATH = $bin }}
      }} elseif ($packet.action -eq 'root-append-windows') {{
        if ($env:PATH) {{ $env:PATH = "$env:PATH;$root\\.agents\\bin" }} else {{ $env:PATH = "$root\\.agents\\bin" }}
      }} else {{
        $env:PATH = "$root\\.agents\\bin;$env:PATH"
      }}
    }}
  }}
}}
if (-not $global:CskPromptWrapped) {{
  $global:CskOriginalPrompt = (Get-Item Function:prompt -ErrorAction SilentlyContinue).ScriptBlock
  function global:prompt {{
    Invoke-CskAutoEnv
    if ($global:CskOriginalPrompt) {{
      return & $global:CskOriginalPrompt
    }}
    return "PS $($executionContext.SessionState.Path.CurrentLocation)> "
  }}
  $global:CskPromptWrapped = $true
}}
Invoke-CskAutoEnv
'''
