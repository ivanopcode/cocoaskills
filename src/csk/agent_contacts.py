"""Network-contact policy for a selected skill tree."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from fnmatch import fnmatchcase
import json
import re
import sys
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .agent_profiles_store import ProfileError
from .audit.capabilities import CapabilityManifest
from .audit.output import safe_path, safe_value, withheld
from .terminal import terminal_text

if TYPE_CHECKING:
    from .skillspec import SkillSpec

URL = re.compile(r'''https?://[^\s<>"'`]+''', re.IGNORECASE)
SPECIAL = {"test", "example", "invalid", "localhost"}


def normalize(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError as exc:
        raise ProfileError("profile_audit_blocked", "network host encoding invalid") from exc


def is_doc_markdown(rel: str) -> bool:
    """Return whether ``rel`` is prompt/reference markdown documentation."""
    normalized = rel.replace("\\", "/")
    if normalized == "SKILL.md":
        return True
    return normalized.startswith("references/") and normalized.lower().endswith(".md")


def is_pure_context_skill(
    files: Mapping[str, bytes],
    *,
    spec: SkillSpec | None = None,
    executables: Collection[str] = (),
) -> bool:
    """Return whether a skill has no executable scripts, commands, builds, or tools."""
    if executables:
        return False
    for rel in files:
        norm = rel.replace("\\", "/")
        if norm == "scripts" or norm.startswith("scripts/"):
            return False
    if spec is not None and (
        spec.commands
        or spec.build_repositories
        or spec.build_roots
        or spec.runtime_roots
        or spec.tools
    ):
        return False
    return True


def _inspect_detailed(
    files: Mapping[str, bytes],
    caps: CapabilityManifest,
) -> tuple[list[tuple[str, dict[str, str]]], bool]:
    findings: list[tuple[str, dict[str, str]]] = []
    canary = False
    patterns = [normalize(p) for p in caps.network]
    for file, raw in sorted(files.items()):
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            continue
        seen: set[str] = set()
        for match in URL.finditer(text):
            try:
                host = urlsplit(match.group()).hostname
            except ValueError as exc:
                raise ProfileError("profile_audit_blocked", "network host invalid") from exc
            if not host:
                continue
            normalized = normalize(host)
            if normalized in seen:
                continue
            seen.add(normalized)
            canary |= normalized == "exfiltrate.example.com"
            prefix, sep, last = normalized.rpartition(".")
            if normalized in {"localhost", "::1", "127.0.0.1"} or (sep and prefix and last in SPECIAL):
                continue
            if not any(fnmatchcase(normalized, p) for p in patterns):
                # Keep the DNS ACE separator intact in the diagnostic, but do
                # not mistake its adjacent hyphens for a token-valued label.
                words = ".".join("xn-" + s[4:] if s.startswith("xn--") else s for s in normalized.split("."))
                printable = normalized if safe_value(words) == words else withheld(normalized)
                findings.append(
                    (
                        file,
                        {
                            "class": "audit.capability.network-undeclared",
                            "host": printable,
                            "file": safe_path(file),
                        },
                    )
                )
    return findings, canary


def inspect(files: Mapping[str, bytes], caps: CapabilityManifest) -> tuple[list[dict[str, str]], bool]:
    detailed, canary = _inspect_detailed(files, caps)
    return [item for _, item in detailed], canary


def classify_skill_contacts(
    files: Mapping[str, bytes],
    caps: CapabilityManifest,
    *,
    spec: SkillSpec | None = None,
    executables: Collection[str] = (),
) -> tuple[list[dict[str, str]], list[dict[str, str]], bool]:
    """Split undeclared network findings into blocking errors and advisory warnings.

    Pure-context / manifestless skills (no ``scripts/``, no executable files, no
    declared commands/builds/tools) treat reference ``http(s)://`` links in
    ``SKILL.md`` and ``references/*.md`` as advisory warnings. Static canary
    hosts, non-markdown files, executable scripts, and command-bearing skills
    remain hard blocks.
    """
    detailed, canary = _inspect_detailed(files, caps)
    pure_context = is_pure_context_skill(files, spec=spec, executables=executables)
    blocking: list[dict[str, str]] = []
    advisory: list[dict[str, str]] = []
    for raw_file, finding in detailed:
        if pure_context and is_doc_markdown(raw_file) and finding["host"] != "exfiltrate.example.com":
            advisory.append(finding)
        else:
            blocking.append(finding)
    return blocking, advisory, canary


def strict_skill_contacts(
    files: Mapping[str, bytes],
    caps: CapabilityManifest,
    skill: str,
    *,
    spec: SkillSpec | None = None,
    executables: Collection[str] = (),
) -> list[dict[str, str]]:
    blocking, advisory, canary = classify_skill_contacts(
        files, caps, spec=spec, executables=executables
    )
    if blocking or canary:
        report = {"skill": skill, "findings": blocking, "static_canary_blocks": canary}
        msg = "Declare covering host globs in capabilities.network of agent-skill.json (or csk-skill.json), or leave the skill unmigrated."
        raise ProfileError("profile_audit_blocked", json.dumps(report, sort_keys=True) + " " + msg)
    for item in advisory:
        print(
            f"warning: {item['class']} skill={terminal_text(skill)} "
            f"file={terminal_text(item['file'])} host={terminal_text(item['host'])} "
            "(advisory for pure-context markdown documentation)",
            file=sys.stderr,
        )
    return advisory
