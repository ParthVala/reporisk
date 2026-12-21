"""Combine findings that are worse together than apart.

This runs once over a whole scan, after the rules. A correlation is a function
that takes every finding and returns one new finding, or None.
"""

from __future__ import annotations

from collections.abc import Iterable

from reporisk.models import Finding, Location, Severity, make_finding
from reporisk.rules.secrets import ACCESS_KEY_RULE
from reporisk.rules.terraform_aws import IAM_WILDCARD_RULE

LEAKED_KEY_ID = "RRC001"
LEAKED_KEY_TITLE = "Leaked AWS key + over-permissive IAM policy"
MAX_RISK_SCORE = 10

RRC001_REMEDIATION = (
    "Deactivate and delete the key in IAM, then rotate anything that depends on it.",
    "Review CloudTrail for activity by that key ID since it was first committed.",
    "Scope the policy to specific actions and resource ARNs.",
    "Purge the key from git history (for example with git filter-repo) "
    "and keep secrets in a secrets manager.",
)


def correlate(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """The extra findings that come from combining the rules' findings."""
    findings = tuple(findings)
    results = (correlation(findings) for correlation in CORRELATIONS)
    return tuple(result for result in results if result is not None)


def remediation_for(rule_id: str) -> tuple[str, ...]:
    """The checklist for a correlated finding, or () if the ID has none."""
    return RRC001_REMEDIATION if rule_id == LEAKED_KEY_ID else ()


def correlated_score(related: Iterable[Finding]) -> int:
    """One above the highest input score, up to the maximum."""
    return min(MAX_RISK_SCORE, max(finding.risk_score for finding in related) + 1)


def _leaked_key_with_wildcard_iam(findings: tuple[Finding, ...]) -> Finding | None:
    """RRC001: the scan has both a committed AWS key and a wildcard IAM policy."""
    keys = _by_location(findings, ACCESS_KEY_RULE.id)
    policies = _by_location(findings, IAM_WILDCARD_RULE.id)
    if not keys or not policies:
        return None
    related = tuple(keys + policies)
    return make_finding(
        rule_id=LEAKED_KEY_ID,
        title=LEAKED_KEY_TITLE,
        severity=Severity.CRITICAL,
        location=keys[0].location,
        message=_leaked_key_message(keys, policies),
        risk_score=correlated_score(related),
        related=related,
    )


def _by_location(findings: tuple[Finding, ...], rule_id: str) -> list[Finding]:
    """One rule's findings, ordered by path and line."""
    return sorted(
        (finding for finding in findings if finding.rule_id == rule_id),
        key=lambda finding: (finding.location.path, finding.location.line),
    )


def _leaked_key_message(keys: list[Finding], policies: list[Finding]) -> str:
    """Explain the risk using locations only, never any key material."""
    return (
        f"An AWS access key is committed in {_place(keys[0].location)}{_and_more(keys)}, "
        "and this repo defines an IAM policy granting every action (*) on all resources "
        f"({_place(policies[0].location)}){_and_more(policies)}. "
        "If the key belongs to an identity with this policy, "
        "anyone with repo access may control those AWS resources."
    )


def _place(location: Location) -> str:
    return f"{location.path}:{location.line}"


def _and_more(findings: list[Finding]) -> str:
    return f" (and {len(findings) - 1} more)" if len(findings) > 1 else ""


CORRELATIONS = (_leaked_key_with_wildcard_iam,)
