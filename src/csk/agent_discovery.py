"""Resolve external csk-* commands exclusively from operator-controlled roots."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

from . import config, global_bins
from .identifiers import is_valid_identifier
from .terminal import terminal_text


def dispatch(argv: list[str]) -> int:
    name = argv[0]
    if not is_valid_identifier(name):
        raise ValueError("subcommand_name_invalid")
    cfg = config.load_config(quiet=True)
    installed = Path(sys.argv[0])
    if installed.name not in {"csk", "csk.exe"} or not installed.is_absolute():
        installed = Path(sys.executable)
    roots = [installed.resolve(strict=True).parent, *(Path(v) for v in cfg.environments.get("provider_directories", []))]
    filename = "csk-" + name + (".exe" if os.name == "nt" else "")
    forbidden = [cfg.path.parent.resolve() / "environments", cfg.skills_root.resolve()]
    shims = global_bins.select_user_bin(cfg.path.parent)
    if shims:
        forbidden.append(shims.resolve())
    for root in roots:
        if not root.is_absolute() or not root.is_dir() or not os.access(root, os.R_OK | os.X_OK):
            raise ValueError(f"subcommand_provider_root_unreadable {root}")
        candidate = root / filename
        try:
            info = candidate.stat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or not os.access(candidate, os.X_OK):
            continue
        selected = candidate.resolve(strict=True)
        if (selected.parent != root.resolve(strict=True) or any(selected.is_relative_to(p) for p in forbidden)
                or any(a == ".agents" and b == "bin" for a, b in zip(selected.parts, selected.parts[1:]))):
            raise ValueError(f"subcommand_provider_untrusted {selected}")
        print(terminal_text(str(selected)), file=sys.stderr)
        result = subprocess.run([str(selected), *argv[1:]])
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    hint = shutil.which(filename)
    consulted = os.pathsep.join(map(str, roots))
    if hint:
        raise ValueError(f"subcommand_provider_untrusted {hint}; consulted {consulted}")
    raise ValueError(f"subcommand_provider_missing: install csk-<name> in one of {consulted}")
