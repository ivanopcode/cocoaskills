"""Transport one inspected project fragment to the interactive shell."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

# An installed hook invokes this exact file with the generating interpreter's
# -I flag. Editable installs and user-site installs keep the same package root.
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from csk import config, hook_trust
from csk.shell_init import powershell_word
from csk.terminal import shell_word, terminal_text

# The previous generated fragments discover their filename from shell metadata.
# Executing a captured buffer gives them a different origin. Only these exact
# LF / Windows CRLF versions receive their original root-and-PATH semantics.
_GENERATED = {
    "env.sh": {"eb6fa96a335e502c7288097ccb5c7835ca206f1a661a00e964a76495f8c350ed",
               "dcad61324faeb664b40715b806864d72219cc8e5f14c6c29c7cb77e3edca9e60"},
    "env.ps1": {"c4b3c001c86cbecce7378767ab6c7ef486b0e0cebebdda61d0897fa72c586b20",
                "395e68ddc9801c480dfc8750ee4b77fff38e5023b8cf3b2d20204426474e40cd"},
}


def _notice(info: hook_trust.Inspection, shell: str) -> str:
    if info.diagnostic is None:
        return ""
    path = os.fspath(info.path)
    shown = terminal_text(path)
    word = shell_word(path) if shell == "posix" else powershell_word(path)
    return f"csk: {info.diagnostic}: {shown}. Run csk hook approve {word}"


def packet(info: hook_trust.Inspection, shell: str, revision: str) -> bytes:
    if shell not in {"posix", "powershell"} or revision not in {"A-warning", "B-enforcing"}:
        raise ValueError("unsupported hook format")
    key = hashlib.sha256(os.fsencode(os.path.normcase(info.path))).hexdigest()
    if info.diagnostic and revision == "B-enforcing":
        action = "skip"
    elif hashlib.sha256(info.data).hexdigest() in _GENERATED[info.path.name]:
        action = "generated"
    else:
        action = "source"
    data = info.data if action == "source" else b""
    notice = _notice(info, shell)
    if shell == "powershell":
        return json.dumps({"key": key, "action": action, "notice": notice,
                           "data": base64.b64encode(data).decode("ascii")}).encode("ascii")
    if b"\0" in data:
        raise ValueError("a POSIX shell fragment cannot contain a NUL")
    # The sentinel preserves trailing newlines across command substitution. The
    # three metadata lines are never evaluated as shell code.
    return f"{key}\n{action}\n{notice}\n".encode("utf-8") + data + b"."


def main() -> int:
    try:
        shell, revision, selected = sys.argv[1:]
        info = hook_trust.inspect_file(config.config_path().absolute().parent, Path(selected))
        output = packet(info, shell, revision)
    except (OSError, ValueError, RuntimeError, UnicodeError):
        print("csk: cannot inspect the project shell environment; activation skipped", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
