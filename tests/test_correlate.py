import pytest

from reporisk.correlate import correlate, correlated_score, remediation_for
from reporisk.models import Location, Severity, make_finding


def finding(rule_id, path, line=1, severity=Severity.HIGH, **kwargs):
    return make_finding(
        rule_id=rule_id,
        title="t",
        severity=severity,
        location=Location(path, line),
        message="m",
        **kwargs,
    )


def key(path="keys.env", line=2):
    return finding("RR001", path, line, Severity.CRITICAL)


def policy(path="infra/iam.tf", line=3):
    return finding("RR006", path, line)


def test_key_and_policy_give_one_critical_finding():
    [result] = correlate((key(), policy()))

    assert result.rule_id == "RRC001"
    assert result.title == "Leaked AWS key + over-permissive IAM policy"
    assert result.severity == Severity.CRITICAL
    assert result.risk_score == 10


@pytest.mark.parametrize("findings", [(), (key(),), (policy(),)])
def test_one_half_of_the_pair_is_not_enough(findings):
    assert correlate(findings) == ()


@pytest.mark.parametrize("rule_ids", [("RR002", "RR005"), ("RR002", "RR006")])
def test_other_rules_do_not_correlate(rule_ids):
    assert correlate(tuple(finding(rule_id, "a.tf") for rule_id in rule_ids)) == ()


def test_every_key_and_policy_is_related_in_order():
    keys = (key("a.env", 9), key("b.env", 1))
    policies = (policy("a.tf", 2), policy("a.tf", 8), policy("z.tf", 1))
    other = finding("RR002", "a.env")

    [result] = correlate((policies[2], keys[1], policies[1], other, keys[0], policies[0]))

    assert result.related == keys + policies


def test_location_is_the_first_keys():
    [result] = correlate((key("b.env", 1), policy("a.tf", 1), key("a.env", 7)))

    assert result.location == Location("a.env", 7)


def test_explanation_names_the_key_and_the_policy():
    [result] = correlate((key(), policy()))

    assert result.message == (
        "An AWS access key is committed in keys.env:2, and this repo defines an IAM policy "
        "granting every action (*) on all resources (infra/iam.tf:3). If the key belongs to "
        "an identity with this policy, anyone with repo access may control those AWS resources."
    )


def test_explanation_counts_the_other_keys_and_policies():
    findings = (key("a.env"), key("b.env"), policy("a.tf"), policy("b.tf"), policy("c.tf"))

    [result] = correlate(findings)

    assert "committed in a.env:2 (and 1 more), and" in result.message
    assert "all resources (a.tf:3) (and 2 more)." in result.message
    assert "b.env" not in result.message
    assert "b.tf" not in result.message


@pytest.mark.parametrize(
    ("scores", "expected"),
    [((7, 7), 8), ((9, 7), 10), ((10, 7), 10)],
)
def test_correlated_score_is_above_the_inputs_and_capped(scores, expected):
    inputs = tuple(finding("RR006", "a.tf", risk_score=score) for score in scores)

    assert correlated_score(inputs) == expected


def test_no_snippet_and_no_key_text():
    [result] = correlate((key(), policy()))

    assert result.snippet is None
    assert "AKIA" not in result.message
    assert "ASIA" not in result.message


def test_remediation_has_four_steps_in_order():
    steps = remediation_for("RRC001")

    assert len(steps) == 4
    assert steps[0].startswith("Deactivate and delete the key")
    assert steps[1].startswith("Review CloudTrail")
    assert steps[2].startswith("Scope the policy")
    assert steps[3].startswith("Purge the key from git history")
