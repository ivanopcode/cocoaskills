"""The environments §1.4 subset of node-semver, including prerelease admission."""
from __future__ import annotations

import operator
import re
from typing import Any

from .agent_profiles_store import ProfileError, VERSION

OPERATORS = {"<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge, "=": operator.eq}


def version_key(version: str) -> tuple[Any, ...]:
    if not VERSION.fullmatch(version):
        raise ProfileError("profile_source_invalid")
    core, _, suffix = version.partition("-")
    parts = tuple((0, int(p)) if p.isdigit() else (1, p) for p in suffix.split(".")) if suffix else ()
    return (*map(int, core.split(".")), int(not suffix), parts)


def _primitive(text: str) -> list[str]:
    match = re.fullmatch(r"(>=|<=|=|<|>|~|\^)?([0-9xX*]+(?:\.[0-9xX*]+){0,2})(?:-([0-9A-Za-z.-]+))?", text)
    if not match:
        raise ProfileError("profile_source_invalid")
    op, core, pre = match.groups()
    nums: list[int] = []
    for component in core.split("."):
        if component in ("x", "X", "*"):
            break
        if not re.fullmatch(r"(?:0|[1-9][0-9]*)", component):
            raise ProfileError("profile_source_invalid")
        nums.append(int(component))
    components = core.split(".")
    if any(c not in ("x", "X", "*") for c in components[len(nums):]):
        raise ProfileError("profile_source_invalid")
    size = len(nums)
    if pre and size != 3:
        raise ProfileError("profile_source_invalid")
    if not size:
        return ["<0.0.0-0"] if op in ("<", ">") else ["*"]
    nums.extend([0] * (3 - size))
    base = ".".join(map(str, nums))
    low = base + ("-" + pre if pre else "")
    version_key(low)
    if size == 3 and op not in ("^", "~"):
        return [(op or "=") + low]
    index = size - 1
    if op == "~":
        index = min(index, 1)
    elif op == "^":
        index = next((i for i, n in enumerate(nums[:size]) if n), index)
    upper = nums[:index] + [nums[index] + 1] + [0] * (2 - index)
    high = ".".join(map(str, upper))
    if op == ">=":
        return [">=" + low]
    if op == ">":
        return [">=" + high]
    if op == "<":
        return ["<" + base + "-0"]
    if op == "<=":
        return ["<" + high + "-0"]
    return [">=" + low, "<" + high + "-0"]


def comparator_sets(expression: str) -> list[list[str]]:
    if expression == "latest":
        return [["*"]]
    if not isinstance(expression, str) or len(expression) > 1024 or not expression.isascii():
        raise ProfileError("profile_source_invalid")
    result = []
    for alternative in expression.split("||"):
        if not alternative.strip() or re.search(r"[^\x20-\x7e]", alternative):
            raise ProfileError("profile_source_invalid")
        group = [term for raw in alternative.split() for term in _primitive(raw)]
        result.append(group)
    return result


def satisfies(version: str, groups: list[list[str]]) -> bool:
    candidate = version_key(version)
    for group in groups:
        prerelease_allowed = bool(candidate[3])
        for term in group:
            if term == "*":
                continue
            match = re.fullmatch(r"(>=|<=|=|<|>)(.+)", term)
            assert match
            op, operand = match.groups()
            target = version_key(operand)
            if not OPERATORS[op](candidate, target):
                break
            if not target[3] and target[:3] == candidate[:3]:
                prerelease_allowed = True
        else:
            if prerelease_allowed:
                return True
    return False


def highest_tag(tags: tuple[str, ...], expression: str) -> str:
    groups = comparator_sets(expression)
    candidates = [tag for tag in tags if tag.startswith("v") and VERSION.fullmatch(tag[1:]) and satisfies(tag[1:], groups)]
    if not candidates:
        raise ProfileError("context_range_conflict")
    return max(candidates, key=lambda t: version_key(t[1:]))
