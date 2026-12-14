"""Shared test helpers."""

import pytest

from reporisk.models import Location, Severity, make_finding
from reporisk.rules.base import Rule


def _check_for_marker(source):
    for number, line in enumerate(source.text.splitlines(), start=1):
        if "FAKE_MARKER" in line:
            yield make_finding(
                rule_id="TEST001",
                title="Fake rule",
                severity=Severity.HIGH,
                location=Location(source.rel_path, number),
                message="found the marker",
            )


@pytest.fixture
def fake_rule():
    """A rule that flags every line containing FAKE_MARKER."""
    return Rule(
        id="TEST001",
        title="Fake rule",
        severity=Severity.HIGH,
        description="Flags a marker string.",
        remediation="Remove the marker.",
        check=_check_for_marker,
    )
