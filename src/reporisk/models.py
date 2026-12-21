"""Core data types shared by rules, the engine and reporters."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Finding severity. Ordered, so severities compare with < and >=."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


def parse_severity(text: str) -> Severity:
    """Parse a severity name, ignoring case."""
    try:
        return Severity[text.strip().upper()]
    except KeyError:
        names = ", ".join(s.name.lower() for s in Severity)
        raise ValueError(f"unknown severity {text!r}; expected one of: {names}") from None


BASE_SCORES: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 4,
    Severity.HIGH: 7,
    Severity.CRITICAL: 9,
}


@dataclass(frozen=True)
class Location:
    """Where a finding is. `path` is POSIX-style and relative to the scan root."""

    path: str
    line: int
    column: int | None = None


@dataclass(frozen=True)
class Finding:
    """One problem found by a rule. `snippet` must already be redacted."""

    rule_id: str
    title: str
    severity: Severity
    location: Location
    message: str
    risk_score: int
    snippet: str | None = None
    related: tuple[Finding, ...] = ()
    allowlisted: bool = False


@dataclass(frozen=True)
class ScanResult:
    """Everything one scan produced. Build it with `make_scan_result`."""

    findings: tuple[Finding, ...] = ()
    files_scanned: int = 0
    skipped: tuple[tuple[str, str], ...] = ()
    warnings: tuple[str, ...] = ()
    allowlisted: int = 0
    # Findings built from other findings (RRC001), kept apart from `findings`.
    correlated: tuple[Finding, ...] = ()


def make_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    location: Location,
    message: str,
    snippet: str | None = None,
    risk_score: int | None = None,
    related: tuple[Finding, ...] = (),
) -> Finding:
    """Build a Finding, taking `risk_score` from the severity unless given."""
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        location=location,
        message=message,
        risk_score=BASE_SCORES[severity] if risk_score is None else risk_score,
        snippet=snippet,
        related=related,
    )


def sort_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Order by severity (highest first), then path, then line."""
    return tuple(sorted(findings, key=lambda f: (-f.severity, f.location.path, f.location.line)))


def make_scan_result(
    *,
    findings: Iterable[Finding] = (),
    files_scanned: int = 0,
    skipped: Iterable[tuple[str, str]] = (),
    warnings: Iterable[str] = (),
    correlated: Iterable[Finding] = (),
) -> ScanResult:
    """Build a ScanResult with its findings sorted."""
    return ScanResult(
        findings=sort_findings(findings),
        files_scanned=files_scanned,
        skipped=tuple(skipped),
        warnings=tuple(warnings),
        correlated=sort_findings(correlated),
    )


ERROR_EXIT_CODE = 2


def exit_code(result: ScanResult, fail_on: Severity) -> int:
    """2 if the scan has warnings, else 1 if any finding is at or above `fail_on`, else 0.

    Correlated findings count too.

    Warnings mean a rule failed or a path couldn't be read, so the findings may be
    incomplete.
    """
    if result.warnings:
        return ERROR_EXIT_CODE
    return int(any(f.severity >= fail_on for f in result.findings + result.correlated))
