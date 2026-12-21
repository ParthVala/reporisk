"""Machine-readable JSON report."""

from __future__ import annotations

import json
from dataclasses import asdict

from reporisk import __version__
from reporisk.correlate import remediation_for
from reporisk.models import Finding, ScanResult, Severity


def render(result: ScanResult) -> str:
    """The whole report as one JSON document.

    Only fields the findings already hold are written, and rules redact those. The output
    is pure ASCII: everything else is a \\u escape, so printing it can't control a terminal.
    """
    report = {
        "reporisk_version": __version__,
        "findings": [_finding(f) for f in result.findings],
        "correlated_findings": [_correlated(f) for f in result.correlated],
        "warnings": list(result.warnings),
        "skipped": [{"path": path, "reason": reason} for path, reason in result.skipped],
        "summary": _summary(result),
    }
    return json.dumps(report, indent=2, ensure_ascii=True)


def _common(finding: Finding) -> dict[str, object]:
    """The keys that findings and correlated findings share."""
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.name.lower(),
        "risk_score": finding.risk_score,
        "location": asdict(finding.location),
    }


def _finding(finding: Finding) -> dict[str, object]:
    return _common(finding) | {"message": finding.message, "snippet": finding.snippet}


def _correlated(finding: Finding) -> dict[str, object]:
    return _common(finding) | {
        "explanation": finding.message,
        "remediation": list(remediation_for(finding.rule_id)),
        "related": [
            {"rule_id": related.rule_id, "location": asdict(related.location)}
            for related in finding.related
        ],
    }


def _summary(result: ScanResult) -> dict[str, object]:
    by_severity = {
        severity.name.lower(): sum(f.severity == severity for f in result.findings)
        for severity in sorted(Severity, reverse=True)
    }
    return {
        "files_scanned": result.files_scanned,
        "findings": len(result.findings),
        "by_severity": by_severity,
        "correlated_findings": len(result.correlated),
        "warnings": len(result.warnings),
        "skipped": len(result.skipped),
    }
