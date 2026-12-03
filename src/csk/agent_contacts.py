"""Strict network-contact policy for a selected profile skill tree."""
from __future__ import annotations

from fnmatch import fnmatchcase
import json
import re
from urllib.parse import urlsplit

from .agent_profiles_store import ProfileError
from .audit.capabilities import CapabilityManifest
from .audit.output import safe_path, safe_value, withheld

URL = re.compile(r'''https?://[^\s<>"'`]+''',re.IGNORECASE)
SPECIAL = {"test", "example", "invalid", "localhost"}


def normalize(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError as exc:
        raise ProfileError("profile_audit_blocked","network host encoding invalid") from exc


def inspect(files: dict[str,bytes], caps: CapabilityManifest) -> tuple[list[dict[str,str]],bool]:
    findings=[]
    canary=False
    patterns=[normalize(p) for p in caps.network]
    for file, raw in sorted(files.items()):
        try:
            text=raw.decode("utf-8")
        except UnicodeError:
            continue
        seen=set()
        for match in URL.finditer(text):
            try:
                host=urlsplit(match.group()).hostname
            except ValueError as exc:
                raise ProfileError("profile_audit_blocked","network host invalid") from exc
            if not host:
                continue
            normalized=normalize(host)
            if normalized in seen:
                continue
            seen.add(normalized)
            canary |= normalized=="exfiltrate.example.com"
            prefix,sep,last=normalized.rpartition(".")
            if normalized in {"localhost","::1","127.0.0.1"} or (sep and prefix and last in SPECIAL):
                continue
            if not any(fnmatchcase(normalized,p) for p in patterns):
                # Keep the DNS ACE separator intact in the diagnostic, but do
                # not mistake its adjacent hyphens for a token-valued label.
                words = ".".join("xn-" + s[4:] if s.startswith("xn--") else s for s in normalized.split("."))
                printable = normalized if safe_value(words) == words else withheld(normalized)
                findings.append({"class":"audit.capability.network-undeclared","host":printable,"file":safe_path(file)})
    return findings,canary


def strict_skill_contacts(files: dict[str,bytes], caps: CapabilityManifest, skill: str) -> None:
    findings,canary=inspect(files,caps)
    if findings or canary:
        report={"skill":skill,"findings":findings,"static_canary_blocks":canary}
        msg="Declare covering host globs in capabilities.network of agent-skill.json (or csk-skill.json), or leave the skill unmigrated."
        raise ProfileError("profile_audit_blocked",json.dumps(report,sort_keys=True)+" "+msg)
