"""Shell completion script generation for ``csk completion <shell>``."""
from __future__ import annotations

COMPLETION_SHELLS = ("bash", "zsh", "fish", "powershell")

TOP_LEVEL_COMMANDS = (
    "project",
    "profile",
    "config",
    "env",
    "run",
    "skill",
    "audit",
    "doctor",
    "gc",
    "recover",
    "completion",
    "schema",
    "shell-init",
    "global",
    "hybrid",
    "cache",
    "list",
)

SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "project": ("init", "add", "install", "update", "status", "remove", "trust", "resolve"),
    "profile": ("install", "update", "rollback", "list", "status", "remove", "exec", "compose"),
    "config": ("get", "set", "unset", "effective", "show", "build-ssh", "build-https"),
    "env": ("status", "materialize", "repair"),
    "skill": ("check",),
    "completion": COMPLETION_SHELLS,
    "schema": ("list", "show"),
    "global": ("init", "add", "remove", "list", "status", "install", "update", "upgrade"),
    "hybrid": ("add", "remove", "list", "status"),
    "cache": ("prune",),
}


def generate_completion(shell: str) -> str:
    """Return a read-only completion script for ``bash``, ``zsh``, ``fish``, or ``powershell``."""
    if shell == "bash":
        return _bash_completion()
    if shell == "zsh":
        return _zsh_completion()
    if shell == "fish":
        return _fish_completion()
    if shell == "powershell":
        return _powershell_completion()
    raise ValueError(f"invalid_argument: Unsupported completion shell: {shell}")


def _bash_completion() -> str:
    top = " ".join(TOP_LEVEL_COMMANDS)
    cases = "\n".join(
        f"        {cmd}) COMPREPLY=( $(compgen -W \"{' '.join(subs)}\" -- \"$cur\") ); return 0 ;;"
        for cmd, subs in sorted(SUBCOMMANDS.items())
    )
    return f"""# bash completion for csk
_csk_completions() {{
    local cur cmd i pos
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    i=1
    while [[ $i -lt $COMP_CWORD && "${{COMP_WORDS[$i]}}" == -* ]]; do
        ((i++))
    done
    pos=$((COMP_CWORD - i + 1))
    if [[ $pos -le 1 ]]; then
        COMPREPLY=( $(compgen -W "{top} --help --version --non-interactive" -- "$cur") )
        return 0
    fi
    if [[ $pos -eq 2 ]]; then
        cmd="${{COMP_WORDS[$i]}}"
        case "$cmd" in
{cases}
        esac
    fi
}}
complete -F _csk_completions csk
"""


def _zsh_completion() -> str:
    top_entries = "\n".join(f"        '{cmd}'" for cmd in TOP_LEVEL_COMMANDS)
    cases = "\n".join(
        f"        {cmd}) _values 'subcommand' {' '.join(repr(s) for s in subs)} ;;"
        for cmd, subs in sorted(SUBCOMMANDS.items())
    )
    return f"""#compdef csk
_csk() {{
    local -a commands
    local -i i pos
    commands=(
{top_entries}
    )
    i=2
    while (( i < CURRENT )) && [[ "${{words[$i]}}" == -* ]]; do
        (( i++ ))
    done
    pos=$(( CURRENT - i + 2 ))
    if (( pos <= 2 )); then
        _describe 'command' commands
        return
    fi
    if (( pos == 3 )); then
        case "${{words[$i]}}" in
{cases}
        esac
    fi
}}
compdef _csk csk
"""


def _fish_completion() -> str:
    lines = ["# fish completion for csk"]
    for cmd in TOP_LEVEL_COMMANDS:
        lines.append(f"complete -c csk -n '__fish_use_subcommand' -a '{cmd}'")
    for cmd, subs in sorted(SUBCOMMANDS.items()):
        for sub in subs:
            lines.append(f"complete -c csk -n '__fish_seen_subcommand_from {cmd}' -a '{sub}'")
    return "\n".join(lines) + "\n"


def _powershell_completion() -> str:
    top = ", ".join(f"'{cmd}'" for cmd in TOP_LEVEL_COMMANDS)
    sub_map = "; ".join(
        f"'{cmd}' = @({', '.join(repr(s) for s in subs)})"
        for cmd, subs in sorted(SUBCOMMANDS.items())
    )
    return f"""# PowerShell completion for csk
Register-ArgumentCompleter -Native -CommandName csk -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $top = @({top})
    $subs = @{{ {sub_map} }}
    $rawTokens = @($commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }})
    $tokens = @()
    if ($rawTokens.Count -gt 0) {{
        $tokens += $rawTokens[0]
        $i = 1
        $limit = if ([string]::IsNullOrEmpty($wordToComplete)) {{ $rawTokens.Count }} else {{ $rawTokens.Count - 1 }}
        while ($i -lt $limit -and $rawTokens[$i] -like '-*') {{
            $i++
        }}
        for (; $i -lt $rawTokens.Count; $i++) {{
            $tokens += $rawTokens[$i]
        }}
    }}
    $argIndex = if ([string]::IsNullOrEmpty($wordToComplete)) {{ $tokens.Count }} else {{ $tokens.Count - 1 }}
    if ($argIndex -le 1) {{
        $candidates = $top
    }} elseif ($argIndex -eq 2 -and $subs.ContainsKey($tokens[1])) {{
        $candidates = $subs[$tokens[1]]
    }} else {{
        $candidates = @()
    }}
    $candidates | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}
"""
