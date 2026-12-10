"""Network-contact policy for a selected skill tree."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from fnmatch import fnmatchcase
import json
from pathlib import PurePosixPath
import re
import sys
from typing import TYPE_CHECKING, Any
import unicodedata
from urllib.parse import unquote, urlsplit

from . import protocol_json
from .agent_profiles_store import ProfileError
from .audit.capabilities import CapabilityManifest
from .audit.output import safe_path, safe_value, withheld
from .terminal import terminal_text

if TYPE_CHECKING:
    from .skillspec import SkillSpec

URL = re.compile(
    r'''https?://[^\s<>"'`|）】》〉」』］｝〕〗〙〛，、；：！？]+''',
    re.IGNORECASE,
)
_CANARY_HOST = "exfiltrate.example.com"
_CANARY_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?<![A-Za-z0-9-]\.)exfiltrate\.example\.com(?![A-Za-z0-9-])(?!\.[A-Za-z0-9-])",
    re.IGNORECASE,
)
_IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_SURROGATE_ESCAPE_RE = re.compile(
    r"\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][cdefCDEF][0-9a-fA-F]{2})"
)
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})")
_TRAILING_URL_PUNCT = frozenset(",.;:!?*_~}|，、。．｡；：！？…")
_PURE_CONTEXT_ALLOWED_SUFFIXES = frozenset(
    {
        ".md",
        ".markdown",
        ".mdown",
        ".mkd",
        ".txt",
        ".text",
        ".rst",
        ".adoc",
        ".asciidoc",
        ".org",
        ".json",
        ".jsonc",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".csv",
        ".tsv",
        ".xml",
        ".mmd",
        ".mermaid",
        ".puml",
        ".plantuml",
        ".dot",
        ".dsl",
    }
)
_PURE_CONTEXT_ALLOWED_BASENAMES = frozenset(
    {
        "readme",
        "license",
        "licence",
        "notice",
        "changelog",
        "changes",
        "history",
        "authors",
        "contributors",
        "copying",
        "patents",
        "citation",
        ".skill_triggers",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    }
)
_PURE_CONTEXT_DISALLOWED_BASENAMES = frozenset(
    {
        "cmakelists.txt",
        "pom.xml",
        "build.xml",
        "package.json",
        "pyproject.toml",
        "cargo.toml",
        "taskfile.yml",
        "taskfile.yaml",
        "mise.toml",
    }
)
SPECIAL = {"test", "example", "invalid", "localhost"}


def _clean_url_token(raw: str) -> str:
    """Strip trailing Markdown/prose delimiters from a matched URL token."""
    url = raw
    while url:
        last = url[-1]
        if last in _TRAILING_URL_PUNCT:
            url = url[:-1]
        elif last == ")" and url.count(")") > url.count("("):
            url = url[:-1]
        elif last == "]" and url.count("]") > url.count("["):
            url = url[:-1]
        elif not last.isascii() and unicodedata.category(last) in {"Pe", "Pf", "Cf"}:
            url = url[:-1]
        else:
            break
    return url


def _decode_unicode_escapes(text: str) -> str:
    """Decode ``\\uXXXX`` (including surrogate pairs), ``\\UXXXXXXXX``, and ``\\xXX`` escapes."""
    if "\\u" not in text and "\\U" not in text and "\\x" not in text:
        return text

    def _replace_surrogate(match: re.Match[str]) -> str:
        hi = int(match.group(1), 16)
        lo = int(match.group(2), 16)
        return chr(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))

    def _replace_escape(match: re.Match[str]) -> str:
        hex_val = match.group(1) or match.group(2) or match.group(3)
        if hex_val is None:
            return match.group(0)
        codepoint = int(hex_val, 16)
        if 0 <= codepoint <= 0x10FFFF and not (0xD800 <= codepoint <= 0xDFFF):
            return chr(codepoint)
        return match.group(0)

    decoded = _SURROGATE_ESCAPE_RE.sub(_replace_surrogate, text)
    return _UNICODE_ESCAPE_RE.sub(_replace_escape, decoded)


def _contains_canary(text: str) -> bool:
    """Return whether ``text`` mentions the static canary host.

    Decodes ``\\uXXXX``/``\\UXXXXXXXX``/``\\xXX`` escapes and percent-encoded
    sequences, strips Unicode format (``Cf``) characters such as zero-width
    spaces, normalizes NFKC compatibility forms, and maps IDNA dot separators
    (U+3002, U+FF0E, U+FF61) to ASCII ``.`` before matching.
    """
    if _CANARY_RE.search(text):
        return True
    candidate = _decode_unicode_escapes(text)
    if "%" in candidate:
        candidate = unquote(candidate)
        candidate = _decode_unicode_escapes(candidate)
    if candidate == text and text.isascii():
        return False
    if _CANARY_RE.search(candidate):
        return True
    if candidate.isascii():
        return False
    cleaned = "".join(ch for ch in candidate if unicodedata.category(ch) != "Cf")
    cleaned = unicodedata.normalize("NFKC", cleaned).translate(_IDNA_DOTS)
    return _CANARY_RE.search(cleaned) is not None


def _is_pure_context_path(norm: str) -> bool:
    """Return whether ``norm`` is a safe documentation/text/data file path."""
    parts = [part for part in norm.split("/") if part]
    if not parts:
        return False
    if any(part.casefold() == "scripts" for part in parts):
        return False
    path = PurePosixPath(norm)
    name_cf = path.name.casefold()
    if name_cf in _PURE_CONTEXT_DISALLOWED_BASENAMES:
        return False
    suffix = path.suffix.lower()
    if suffix:
        return suffix in _PURE_CONTEXT_ALLOWED_SUFFIXES
    return name_cf in _PURE_CONTEXT_ALLOWED_BASENAMES


def _json_values_equal(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_json_values_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_values_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return bool(left == right)


def _is_under_build_roots(norm_rel: str, build_roots: tuple[str, ...]) -> bool:
    if not build_roots:
        return False
    rel_parts = PurePosixPath(norm_rel).parts
    for root in build_roots:
        root_parts = PurePosixPath(root.replace("\\", "/")).parts
        if root_parts and len(rel_parts) >= len(root_parts) and rel_parts[: len(root_parts)] == root_parts:
            return True
    return False


def _is_validated_manifest_file(
    norm_rel: str,
    spec: SkillSpec | None,
    files: Mapping[str, bytes],
) -> bool:
    if spec is None or spec.source_file is None:
        return False
    source = spec.source_file.replace("\\", "/")
    if source == "agents/runtime.json":
        return False
    if norm_rel == source:
        return True
    if source == "agent-skill.json" and norm_rel == "csk-skill.json":
        primary_raw = files.get("agent-skill.json")
        secondary_raw = files.get("csk-skill.json")
        if primary_raw is None or secondary_raw is None:
            return False
        try:
            return _json_values_equal(
                protocol_json.loads(primary_raw),
                protocol_json.loads(secondary_raw),
            )
        except protocol_json.ProtocolJSONError:
            return False
    return False


def _strip_non_runtime_manifest_metadata(
    data: dict[str, Any],
    spec: SkillSpec,
) -> dict[str, Any]:
    """Strip validated non-runtime metadata URLs from a manifest object.

    Removes only validated non-runtime metadata fields whose values match the
    parsed ``SkillSpec`` (``$schema``, ``dependencies.skills.*.git``,
    ``build_repositories.*.git``, ``dependencies.mcp_servers.*.hint``,
    ``dependencies.commands.*.hint``, and ``commands.*.hint``). All other
    fields remain intact so undeclared runtime URLs stay blocked.
    """
    pruned: dict[str, Any] = dict(data)
    if isinstance(pruned.get("$schema"), str):
        pruned.pop("$schema", None)

    raw_commands = pruned.get("commands")
    if isinstance(raw_commands, dict) and spec.commands:
        new_commands: dict[str, Any] = {}
        for name, entry in raw_commands.items():
            if (
                isinstance(name, str)
                and name in spec.commands
                and isinstance(entry, dict)
                and isinstance(entry.get("hint"), str)
                and spec.commands[name].hint == entry["hint"]
            ):
                new_entry = dict(entry)
                new_entry.pop("hint", None)
                new_commands[name] = new_entry
            else:
                new_commands[name] = entry
        pruned["commands"] = new_commands

    raw_build_repos = pruned.get("build_repositories")
    if isinstance(raw_build_repos, dict) and spec.build_repositories:
        new_build_repos: dict[str, Any] = {}
        for name, entry in raw_build_repos.items():
            if (
                isinstance(name, str)
                and name in spec.build_repositories
                and isinstance(entry, dict)
                and isinstance(entry.get("git"), str)
                and spec.build_repositories[name].git == entry["git"]
            ):
                new_entry = dict(entry)
                new_entry.pop("git", None)
                new_build_repos[name] = new_entry
            else:
                new_build_repos[name] = entry
        pruned["build_repositories"] = new_build_repos

    raw_deps = pruned.get("dependencies")
    if isinstance(raw_deps, dict):
        new_deps = dict(raw_deps)

        raw_req_skills = new_deps.get("skills")
        if isinstance(raw_req_skills, dict) and spec.requirements:
            new_req_skills: dict[str, Any] = {}
            for name, entry in raw_req_skills.items():
                if (
                    isinstance(name, str)
                    and name in spec.requirements
                    and isinstance(entry, dict)
                    and isinstance(entry.get("git"), str)
                    and spec.requirements[name].git == entry["git"]
                ):
                    new_entry = dict(entry)
                    new_entry.pop("git", None)
                    new_req_skills[name] = new_entry
                else:
                    new_req_skills[name] = entry
            new_deps["skills"] = new_req_skills

        raw_mcp = new_deps.get("mcp_servers")
        if isinstance(raw_mcp, dict) and spec.mcp_servers:
            new_mcp: dict[str, Any] = {}
            for name, entry in raw_mcp.items():
                if (
                    isinstance(name, str)
                    and name in spec.mcp_servers
                    and isinstance(entry, dict)
                    and isinstance(entry.get("hint"), str)
                    and spec.mcp_servers[name].hint == entry["hint"]
                ):
                    new_entry = dict(entry)
                    new_entry.pop("hint", None)
                    new_mcp[name] = new_entry
                else:
                    new_mcp[name] = entry
            new_deps["mcp_servers"] = new_mcp

        raw_dep_cmds = new_deps.get("commands")
        if isinstance(raw_dep_cmds, dict) and spec.dependencies:
            new_dep_cmds: dict[str, Any] = {}
            for name, entry in raw_dep_cmds.items():
                if (
                    isinstance(name, str)
                    and name in spec.dependencies
                    and isinstance(entry, dict)
                    and isinstance(entry.get("hint"), str)
                    and spec.dependencies[name].hint == entry["hint"]
                ):
                    new_entry = dict(entry)
                    new_entry.pop("hint", None)
                    new_dep_cmds[name] = new_entry
                else:
                    new_dep_cmds[name] = entry
            new_deps["commands"] = new_dep_cmds

        pruned["dependencies"] = new_deps

    return pruned


def _strip_go_comments(source: str) -> str:
    """Remove Go ``//`` and ``/* ... */`` comments while preserving literals.

    Preserves interpreted strings (``"..."``), raw strings (backtick-quoted),
    rune literals (``'...'``), ``//go:generate`` directives, and unterminated
    block comments (fail-closed) so runtime URLs in Go code remain inspected.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == '"':
            start = i
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == '"' or c == "\n":
                    break
            out.append(source[start:i])
        elif ch == "`":
            start = i
            i += 1
            end = source.find("`", i)
            if end == -1:
                out.append(source[start:])
                break
            i = end + 1
            out.append(source[start:i])
        elif ch == "'":
            start = i
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == "'" or c == "\n":
                    break
            out.append(source[start:i])
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            line = source[i:] if nl == -1 else source[i:nl]
            if line.startswith("//go:generate"):
                out.append(line)
            else:
                out.append(" ")
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                out.append(source[i:])
                break
            block = source[i : end + 2]
            out.append("\n" if "\n" in block else " ")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _prepare_runtime_contact_text(
    norm_rel: str,
    raw: bytes,
    text: str,
    *,
    files: Mapping[str, bytes],
    spec: SkillSpec | None,
    executable_set: frozenset[str],
) -> tuple[str | None, bool]:
    """Return ``(text_for_runtime_url_scan, extra_canary_detected)`` for one file.

    Always leaves ``+x`` executables intact for full runtime URL inspection.
    For non-executable files under ``spec.build_roots``, excludes only Go
    module metadata (``go.mod``, ``go.sum``) and strips only Go comments from
    ``.go`` source files while preserving all Go code/string literals and all
    non-Go scripts/files (the caller still scans raw bytes for the static
    canary). For validated non-executable schema manifests, checks the decoded
    JSON for escaped canaries and strips only validated non-runtime metadata
    fields before runtime URL inspection.
    """
    if spec is None or norm_rel in executable_set:
        return text, False
    if _is_under_build_roots(norm_rel, spec.build_roots):
        name_lower = PurePosixPath(norm_rel).name.lower()
        if name_lower in {"go.mod", "go.sum"}:
            return None, False
        if name_lower.endswith(".go"):
            return _strip_go_comments(text), False
        return text, False
    if _is_validated_manifest_file(norm_rel, spec, files):
        try:
            data = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError:
            return text, False
        if not isinstance(data, dict):
            return text, False
        decoded_canary = _contains_canary(json.dumps(data, ensure_ascii=False))
        pruned = _strip_non_runtime_manifest_metadata(data, spec)
        return json.dumps(pruned, ensure_ascii=False), decoded_canary
    return text, False


def normalize(host: str) -> str:
    if "%" in host and ":" not in host:
        unquoted = unquote(host)
        try:
            decoded = unquoted.encode("idna").decode("ascii").lower().removesuffix(".")
        except UnicodeError:
            decoded = ""
        if decoded == _CANARY_HOST or _contains_canary(unquoted):
            return _CANARY_HOST
        raise ProfileError("profile_audit_blocked", "network host invalid")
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
    """Return whether a skill is a pure-context manifestless documentation skill."""
    if executables:
        return False
    for rel, raw in files.items():
        norm = rel.replace("\\", "/")
        if not _is_pure_context_path(norm):
            return False
        if raw.lstrip(b"\xef\xbb\xbf").startswith(b"#!"):
            return False
    if spec is not None:
        if (
            spec.commands
            or spec.build_repositories
            or spec.build_roots
            or spec.runtime_roots
            or spec.tools
            or spec.dependencies
            or spec.requirements
            or spec.mcp_servers
        ):
            return False
        if spec.source_file is not None and spec.schema_version >= 3:
            return False
    return True


def _inspect_detailed(
    files: Mapping[str, bytes],
    caps: CapabilityManifest,
    *,
    spec: SkillSpec | None = None,
    executables: Collection[str] = (),
) -> tuple[list[tuple[str, str, dict[str, str]]], bool]:
    findings: list[tuple[str, str, dict[str, str]]] = []
    canary = False
    patterns = [normalize(p) for p in caps.network]
    executable_set = frozenset(path.replace("\\", "/") for path in executables)
    for file, raw in sorted(files.items()):
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            continue
        if _contains_canary(text):
            canary = True
        norm_rel = file.replace("\\", "/")
        scan_text, extra_canary = _prepare_runtime_contact_text(
            norm_rel,
            raw,
            text,
            files=files,
            spec=spec,
            executable_set=executable_set,
        )
        if extra_canary:
            canary = True
        if scan_text is None:
            continue
        seen: set[str] = set()
        for match in URL.finditer(scan_text):
            cleaned = _clean_url_token(match.group())
            try:
                host = urlsplit(cleaned).hostname
            except ValueError as exc:
                raise ProfileError("profile_audit_blocked", "network host invalid") from exc
            if not host:
                continue
            normalized = normalize(host)
            if normalized in seen:
                continue
            seen.add(normalized)
            canary |= normalized == _CANARY_HOST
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
                        normalized,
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
    return [item for _, _, item in detailed], canary


def classify_skill_contacts(
    files: Mapping[str, bytes],
    caps: CapabilityManifest,
    *,
    spec: SkillSpec | None = None,
    executables: Collection[str] = (),
) -> tuple[list[dict[str, str]], list[dict[str, str]], bool]:
    """Split undeclared network findings into blocking errors and advisory warnings.

    Pure-context / manifestless skills (no ``scripts/``, no executable or script
    files, no declared commands/builds/tools/dependencies/v3+ manifests) treat
    reference ``http(s)://`` links in ``SKILL.md`` and ``references/*.md`` as
    advisory warnings. Static canary hosts, non-markdown files, executable or
    script files, and manifested/command-bearing skills remain hard blocks.
    """
    detailed, canary = _inspect_detailed(files, caps, spec=spec, executables=executables)
    pure_context = is_pure_context_skill(files, spec=spec, executables=executables)
    blocking: list[dict[str, str]] = []
    advisory: list[dict[str, str]] = []
    for raw_file, normalized_host, finding in detailed:
        if pure_context and is_doc_markdown(raw_file) and normalized_host != _CANARY_HOST:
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
