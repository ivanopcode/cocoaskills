from __future__ import annotations

from .model import TEXT_LIMIT_EVIDENCE, Decision, Finding, Severity


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def incomplete(findings: tuple[Finding, ...]) -> bool:
    """Resource limits left part of the input or its findings unexamined."""
    return any(
        finding.id in {"audit.request.too-large", "static.opaque.finding-limit"}
        or (finding.id == "static.opaque.unanalyzable-artifact" and finding.evidence == TEXT_LIMIT_EVIDENCE)
        for finding in findings
    )


def decide(findings: tuple[Finding, ...], *, mode: str, fail_on: str) -> Decision:
    if not findings:
        return Decision.ALLOW
    if mode == "strict" and incomplete(findings):
        return Decision.BLOCK
    if mode != "strict" or fail_on == "off":
        return Decision.WARN
    threshold = _threshold_rank(fail_on)
    if any(_SEVERITY_RANK[finding.severity] >= threshold for finding in findings if finding.verifiable):
        return Decision.BLOCK
    return Decision.WARN


def _threshold_rank(value: str) -> int:
    try:
        return _SEVERITY_RANK[Severity(value)]
    except ValueError:
        return _SEVERITY_RANK[Severity.HIGH]
