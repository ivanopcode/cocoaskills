"""Platform spellings of absolute paths used by policy and fetcher tests."""

from __future__ import annotations

import os


def absolute(posix_path: str) -> str:
    """Spell a POSIX absolute path as an absolute path of this platform.

    On Windows a path without a drive is relative to the current drive, and
    csk refuses it wherever an absolute path is required, so the same location
    gets an explicit drive there. Other platforms keep the path unchanged.
    """
    if os.name == "nt" and posix_path.startswith("/") and not posix_path.startswith("//"):
        return "C:" + posix_path
    return posix_path
