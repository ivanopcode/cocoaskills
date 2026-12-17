"""The ``dev`` extra pins the type checker that CI runs to one exact release.

mypy 2.5.0 reached PyPI on 2026-12-16 and failed the strict type check on an
unchanged tree, because the extra then accepted any ``mypy>=1.14``.
"""

from __future__ import annotations

from pathlib import Path
import re
import tomllib

import pytest

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
_EXACT_MYPY_PIN = re.compile(r"mypy==[0-9]+\.[0-9]+\.[0-9]+")
_MYPY_NAME = re.compile(r"\s*mypy(?![A-Za-z0-9_.-])", re.IGNORECASE)


def _mypy_requirements(requirements: list[str]) -> list[str]:
    return [item for item in requirements if _MYPY_NAME.match(item)]


def _is_exact_mypy_pin(requirement: str) -> bool:
    return _EXACT_MYPY_PIN.fullmatch(requirement) is not None


# Claim: the committed dev extra names mypy exactly once, as an exact
# MAJOR.MINOR.PATCH pin, so `pip install -e ".[dev]"` in the CI type-check job
# always installs the same mypy release.
def test_dev_extra_pins_one_exact_mypy_release() -> None:
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    dev = project["project"]["optional-dependencies"]["dev"]
    requirements = _mypy_requirements(dev)
    assert len(requirements) == 1, requirements
    assert _is_exact_mypy_pin(requirements[0]), requirements[0]


# Claim: the pin check rejects every form that lets a new mypy release in
# without a pull request (ranges, wildcards, compatible-release, a bare name,
# extras, or a marker that leaves other interpreters unpinned), and the name
# match does not mistake other packages for mypy.
@pytest.mark.parametrize(
    "requirement",
    [
        "mypy",
        "mypy>=1.14",
        "mypy>=2.5,<2.6",
        "mypy~=2.5.0",
        "mypy==2.5.*",
        "mypy==2.5",
        "mypy===2.5.0",
        "mypy[reports]==2.5.0",
        "mypy==2.5.0; python_version < '3.13'",
    ],
)
def test_exact_pin_check_rejects_open_mypy_requirements(requirement: str) -> None:
    assert _mypy_requirements([requirement]) == [requirement]
    assert not _is_exact_mypy_pin(requirement)


# Claim: only the mypy distribution itself counts, matched case-insensitively
# like pip does; mypy-extensions and stub packages are not mistaken for it.
def test_mypy_name_match_ignores_other_packages() -> None:
    assert _mypy_requirements(["mypy-extensions>=1", "types-mypy==1.0.0", "pytest>=9"]) == []
    assert _mypy_requirements(["MyPy==2.5.0"]) == ["MyPy==2.5.0"]
