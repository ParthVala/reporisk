import dataclasses

import pytest

from reporisk.models import (
    BASE_SCORES,
    Location,
    Severity,
    exit_code,
    make_finding,
    make_scan_result,
    parse_severity,
    sort_findings,
)


def sample(severity=Severity.HIGH, path="a.txt", line=1, **kwargs):
    return make_finding(
        rule_id="RRTEST",
        title="Test finding",
        severity=severity,
        location=Location(path=path, line=line),
        message="test message",
        **kwargs,
    )


def test_severity_ordering():
    assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


@pytest.mark.parametrize("text", ["high", "High", "HIGH"])
def test_parse_severity_is_case_insensitive(text):
    assert parse_severity(text) is Severity.HIGH


def test_parse_severity_rejects_unknown():
    with pytest.raises(ValueError):
        parse_severity("bogus")


@pytest.mark.parametrize(
    ("severity", "score"),
    [
        (Severity.LOW, 1),
        (Severity.MEDIUM, 4),
        (Severity.HIGH, 7),
        (Severity.CRITICAL, 9),
    ],
)
def test_risk_score_defaults_to_base_score(severity, score):
    assert BASE_SCORES[severity] == score
    assert sample(severity=severity).risk_score == score


def test_explicit_risk_score_overrides_default():
    assert sample(risk_score=10).risk_score == 10


def test_related_defaults_to_empty():
    assert sample().related == ()


def test_finding_is_not_allowlisted_by_default():
    assert sample().allowlisted is False


def test_finding_can_be_marked_allowlisted():
    assert dataclasses.replace(sample(), allowlisted=True).allowlisted is True


def test_finding_is_immutable():
    finding = sample()
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.message = "changed"


def test_location_column_is_optional():
    assert Location(path="a.txt", line=3).column is None


def unsorted_findings():
    medium = sample(Severity.MEDIUM, path="a.txt", line=1)
    high_b = sample(Severity.HIGH, path="b.txt", line=1)
    high_a_5 = sample(Severity.HIGH, path="a.txt", line=5)
    high_a_2 = sample(Severity.HIGH, path="a.txt", line=2)
    critical = sample(Severity.CRITICAL, path="z.txt", line=9)
    given = [medium, high_b, high_a_5, high_a_2, critical]
    expected = (critical, high_a_2, high_a_5, high_b, medium)
    return given, expected


def test_sort_findings():
    given, expected = unsorted_findings()
    assert sort_findings(given) == expected


def test_make_scan_result_sorts_findings():
    given, expected = unsorted_findings()
    assert make_scan_result(findings=given).findings == expected


def test_scan_result_defaults():
    result = make_scan_result()
    assert result.findings == ()
    assert result.files_scanned == 0
    assert result.skipped == ()
    assert result.warnings == ()


def test_scan_result_allowlisted_count_defaults_to_zero():
    assert make_scan_result().allowlisted == 0


def test_scan_result_is_immutable():
    result = make_scan_result()
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.files_scanned = 1


@pytest.mark.parametrize(
    ("severities", "fail_on", "expected"),
    [
        ([], Severity.HIGH, 0),
        ([Severity.MEDIUM], Severity.HIGH, 0),
        ([Severity.LOW, Severity.MEDIUM], Severity.HIGH, 0),
        ([Severity.HIGH], Severity.HIGH, 1),
        ([Severity.CRITICAL], Severity.HIGH, 1),
        ([Severity.MEDIUM], Severity.MEDIUM, 1),
        ([Severity.HIGH], Severity.CRITICAL, 0),
    ],
)
def test_exit_code(severities, fail_on, expected):
    result = make_scan_result(findings=[sample(s) for s in severities])
    assert exit_code(result, fail_on) == expected


@pytest.mark.parametrize("severities", [[], [Severity.CRITICAL]])
def test_exit_code_is_2_when_the_scan_has_warnings(severities):
    result = make_scan_result(
        findings=[sample(s) for s in severities], warnings=["rule X failed on a.txt: KeyError"]
    )

    assert exit_code(result, Severity.HIGH) == 2


def test_scan_result_correlated_defaults_to_empty():
    assert make_scan_result().correlated == ()


def test_make_scan_result_sorts_correlated_findings():
    given, expected = unsorted_findings()
    assert make_scan_result(correlated=given).correlated == expected


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [(Severity.HIGH, 1), (Severity.CRITICAL, 1)],
)
def test_exit_code_counts_correlated_findings(fail_on, expected):
    result = make_scan_result(correlated=[sample(Severity.CRITICAL)])

    assert exit_code(result, fail_on) == expected
