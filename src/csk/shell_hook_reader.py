"""Report one project fragment's trust decision to the interactive shell."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

# A hook generated for an editable or user-site installation invokes this exact
# file with -I; those installations keep the same package root. A site
# installation runs it as ``-I -m csk.shell_hook_reader`` instead.
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from csk import config, hook_trust
from csk.locking import LockError
from csk.shell_init import powershell_word
from csk.terminal import shell_word, terminal_text

SHELLS = ("posix", "powershell")
REVISIONS = ("A-warning", "B-enforcing")
UNAPPROVED = "shell_hook_env_unapproved"

# Every project fragment a released csk generated, keyed by the SHA-256 of its
# LF bytes and of the CRLF bytes Windows text mode wrote. These fragments find
# their project through BASH_SOURCE, %N or $MyInvocation, which do not name the
# file when the inspected bytes are evaluated from a buffer. Revision B
# therefore applies an approved template itself, with the root and PATH
# semantics of the release that wrote it. Revision A sources every candidate
# by its path exactly as earlier hooks did and never needs this table.
_TEMPLATES = {
    "posix": {
        # v0.1.0-v0.6.0: located itself through BASH_SOURCE only; prepends.
        "5473b46316d9a763ae7679dfb73bdeb3961ad985c2d3b3b5189cc059210c1c32": "root-prepend",
        "81d0c31f5b2380ea5ca991621259a2cc70e21d365dece739a29fd9b99fefdb4f": "root-prepend",
        # v0.8.0-v0.18.3: BASH_SOURCE, %N or $0 with dirname; prepends.
        "04cfca9d460f302130a640919ac3c06ee82db4be253090c4b152e4ed8d5fcc00": "root-prepend",
        "7d92d421726cea819250b051acd5ca8e4abff2694ddcfcdd657f7ad04360f8c3": "root-prepend",
        # v0.19.0 and later: appends.
        "eb6fa96a335e502c7288097ccb5c7835ca206f1a661a00e964a76495f8c350ed": "root-append",
        "dcad61324faeb664b40715b806864d72219cc8e5f14c6c29c7cb77e3edca9e60": "root-append",
    },
    "powershell": {
        # v0.1.0-v0.18.3: "$root\.agents\bin;$env:PATH".
        "8d1669cd70829ccbf64ec0df2375c7adb1f3d8b081d1a1f5cfb8c4696ed751da": "root-prepend-windows",
        "710bc43ffe47c1540b725a50cd2a4ae3fd66d72e6e34b5b4a752a86514c2424e": "root-prepend-windows",
        # v0.19.0-v0.24.1: "$env:PATH;$root\.agents\bin".
        "ff0b239d52ef7be6785bd48ce8446c76968afdd80d3a64d40f584e26a44e59d5": "root-append-windows",
        "b9ae535327b63501d305bb3269b5e692398b6f94fd44a2e8aaaf536f91ac1b86": "root-append-windows",
        # v0.25.0: the platform path separator and Join-Path.
        "c4b3c001c86cbecce7378767ab6c7ef486b0e0cebebdda61d0897fa72c586b20": "root-append",
        "395e68ddc9801c480dfc8750ee4b77fff38e5023b8cf3b2d20204426474e40cd": "root-append",
    },
}


def _notice(info: hook_trust.Inspection, shell: str) -> str:
    if info.diagnostic is None:
        return ""
    path = os.fspath(info.path)
    shown = terminal_text(path)
    word = shell_word(path) if shell == "posix" else powershell_word(path)
    return f"csk: {info.diagnostic}: {shown}. Run csk hook approve {word}"


def action_for(info: hook_trust.Inspection, shell: str, revision: str) -> str:
    """Revision A always sources the file by path; B applies only trusted bytes."""
    if revision == "A-warning":
        return "legacy"
    if info.diagnostic is not None:
        return "skip"
    return _TEMPLATES[shell].get(hashlib.sha256(info.data).hexdigest(), "eval")


def packet(info: hook_trust.Inspection, shell: str, revision: str) -> bytes:
    if shell not in SHELLS or revision not in REVISIONS:
        raise ValueError("unsupported hook format")
    key = hashlib.sha256(os.fsencode(os.path.normcase(info.path))).hexdigest()
    action = action_for(info, shell, revision)
    data = info.data if action == "eval" else b""
    notice = _notice(info, shell)
    if shell == "powershell":
        return json.dumps({"key": key, "action": action, "notice": notice,
                           "data": base64.b64encode(data).decode("ascii")}).encode("ascii")
    if b"\0" in data:
        raise ValueError("a POSIX shell fragment cannot contain a NUL")
    # The sentinel preserves trailing newlines across command substitution. The
    # three metadata lines are never evaluated as shell code.
    return f"{key}\n{action}\n{notice}\n".encode("utf-8") + data + b"."


def untrusted(selected: Path) -> hook_trust.Inspection:
    """An inspection that could not establish trust: the file is unapproved."""
    try:
        path = hook_trust.canonical_file(selected)
    except Exception:  # noqa: BLE001 - only the displayed spelling depends on it
        path = Path(os.path.abspath(selected))
    return hook_trust.Inspection(path, b"", UNAPPROVED, None)


def decide(shell: str, revision: str, selected: str) -> bytes:
    candidate = Path(selected)
    try:
        info = hook_trust.inspect_file(config.config_path().absolute().parent, candidate)
        return packet(info, shell, revision)
    except (OSError, ValueError, RuntimeError, LockError):
        # An unreadable, linked or special fragment, an approval store that is
        # unsafe or inside the project, or a project identity that cannot be
        # resolved cannot establish trust, so the candidate is unapproved.
        # Revision A still sources it by path (manager profile 8.1 and 8.5);
        # revision B skips it.
        return packet(untrusted(candidate), shell, revision)


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 3 or arguments[0] not in SHELLS or arguments[1] not in REVISIONS:
        print("usage: shell_hook_reader {posix|powershell} {A-warning|B-enforcing} PATH", file=sys.stderr)
        return 2
    output = decide(*arguments)
    try:
        sys.stdout.buffer.write(output)
        sys.stdout.flush()
    except OSError:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
