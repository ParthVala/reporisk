from dataclasses import replace
from pathlib import Path

import pytest

from reporisk import correlate
from reporisk.config import Config
from reporisk.engine import scan
from reporisk.models import Location, Severity, make_finding
from reporisk.rules.terraform_aws import IAM_WILDCARD_RULE

CORRELATION = Path(__file__).parent / "fixtures" / "correlation"


def write(root, rel_path, text="FAKE_MARKER\n"):
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def places(result):
    return [(f.rule_id, f.location.path, f.location.line) for f in result.findings]


def finding(rule_id, path, severity=Severity.HIGH):
    return make_finding(
        rule_id=rule_id,
        title="t",
        severity=severity,
        location=Location(path, 1),
        message="m",
    )


def explode(*args):
    raise RuntimeError("boom")


def test_collects_findings_from_every_file(tmp_path, fake_rule):
    write(tmp_path, "a.txt", "clean\nFAKE_MARKER\n")
    write(tmp_path, "sub/b.txt")
    write(tmp_path, "clean.txt", "nothing here\n")

    result = scan(tmp_path, Config(), (fake_rule,))

    assert places(result) == [("TEST001", "a.txt", 2), ("TEST001", "sub/b.txt", 1)]
    assert result.files_scanned == 3
    assert result.warnings == ()


def test_runs_every_rule(tmp_path, fake_rule):
    write(tmp_path, "a.txt")
    other = replace(fake_rule, id="TEST002", check=lambda s, c: [finding("TEST002", s.rel_path)])

    result = scan(tmp_path, Config(), (fake_rule, other))

    assert [f.rule_id for f in result.findings] == ["TEST001", "TEST002"]


def test_check_receives_the_scan_config(tmp_path, fake_rule):
    write(tmp_path, "a.txt")
    write(tmp_path, "b.txt")
    config = Config(max_file_size=100)
    received = []

    def check(source, config):
        received.append(config)
        return []

    result = scan(tmp_path, config, (replace(fake_rule, check=check),))

    assert result.warnings == ()
    assert len(received) == 2
    assert all(item is config for item in received)


def test_rule_only_sees_files_it_applies_to(tmp_path, fake_rule):
    write(tmp_path, "main.tf")
    write(tmp_path, "app.py")
    rule = replace(fake_rule, applies_to=lambda s: s.rel_path.endswith(".tf"))

    result = scan(tmp_path, Config(), (rule,))

    assert places(result) == [("TEST001", "main.tf", 1)]
    assert result.files_scanned == 2


def test_skipped_files_are_recorded_and_not_checked(tmp_path, fake_rule):
    (tmp_path / "blob.bin").write_bytes(b"FAKE_MARKER\0")

    result = scan(tmp_path, Config(), (fake_rule,))

    assert result.skipped == (("blob.bin", "binary"),)
    assert result.findings == ()
    assert result.files_scanned == 0


@pytest.mark.parametrize("rel_path", ["locked.txt", "locked"])
def test_unreadable_path_is_a_warning_not_a_skip(tmp_path, fake_rule, make_unreadable, rel_path):
    write(tmp_path, "locked.txt")
    write(tmp_path, "locked/inside.txt")
    write(tmp_path, "open.txt")
    make_unreadable(tmp_path / rel_path)

    result = scan(tmp_path, Config(), (fake_rule,))

    assert result.warnings == (f"could not read {rel_path}",)
    assert result.skipped == ()
    assert "open.txt" in [f.location.path for f in result.findings]
    assert result.files_scanned == 2


def test_binary_and_large_files_are_not_warnings(tmp_path, fake_rule):
    (tmp_path / "blob.bin").write_bytes(b"\0")
    write(tmp_path, "big.txt", "a" * 11)

    result = scan(tmp_path, Config(max_file_size=10), (fake_rule,))

    assert result.skipped == (("big.txt", "too large"), ("blob.bin", "binary"))
    assert result.warnings == ()


def test_excluded_files_are_not_scanned(tmp_path, fake_rule):
    write(tmp_path, "vendor/lib.txt")
    write(tmp_path, "app.txt")

    result = scan(tmp_path, Config(exclude=("vendor/*",)), (fake_rule,))

    assert places(result) == [("TEST001", "app.txt", 1)]
    assert result.files_scanned == 1


def test_findings_are_sorted_by_severity_then_path(tmp_path, fake_rule):
    write(tmp_path, "a.txt")
    write(tmp_path, "b.txt")

    def check(source, config):
        severity = Severity.CRITICAL if source.rel_path == "b.txt" else Severity.LOW
        return [finding("TEST001", source.rel_path, severity)]

    result = scan(tmp_path, Config(), (replace(fake_rule, check=check),))

    assert [f.location.path for f in result.findings] == ["b.txt", "a.txt"]


def test_raising_rule_warns_and_scan_continues(tmp_path, fake_rule):
    write(tmp_path, "a.txt")
    write(tmp_path, "b.txt")
    broken = replace(fake_rule, id="BROKEN", check=explode)

    result = scan(tmp_path, Config(), (broken, fake_rule))

    assert places(result) == [("TEST001", "a.txt", 1), ("TEST001", "b.txt", 1)]
    assert result.warnings == (
        "rule BROKEN failed on a.txt: RuntimeError",
        "rule BROKEN failed on b.txt: RuntimeError",
    )
    assert result.files_scanned == 2


def test_findings_before_a_failure_are_kept(tmp_path, fake_rule):
    write(tmp_path, "a.txt")

    def check(source, config):
        yield finding("TEST001", source.rel_path)
        raise RuntimeError("boom")

    result = scan(tmp_path, Config(), (replace(fake_rule, check=check),))

    assert places(result) == [("TEST001", "a.txt", 1)]
    assert len(result.warnings) == 1


def test_raising_applies_to_warns_and_scan_continues(tmp_path, fake_rule):
    write(tmp_path, "a.txt")
    broken = replace(fake_rule, id="BROKEN", applies_to=explode)

    result = scan(tmp_path, Config(), (broken, fake_rule))

    assert places(result) == [("TEST001", "a.txt", 1)]
    assert result.warnings == ("rule BROKEN failed on a.txt: RuntimeError",)


def test_warning_omits_the_exception_message(tmp_path, fake_rule):
    write(tmp_path, "a.txt", "made-up-secret-value\n")

    def check(source, config):
        raise ValueError(f"cannot parse {source.text}")

    result = scan(tmp_path, Config(), (replace(fake_rule, check=check),))

    assert result.warnings == ("rule TEST001 failed on a.txt: ValueError",)


def test_missing_root_raises(tmp_path, fake_rule):
    with pytest.raises(OSError):
        scan(tmp_path / "nope", Config(), (fake_rule,))


def test_key_and_wildcard_policy_are_correlated():
    result = scan(CORRELATION / "positive", Config())

    assert places(result) == [("RR001", "keys.env", 2), ("RR006", "infra/iam.tf", 3)]
    assert [f.rule_id for f in result.correlated] == ["RRC001"]
    assert result.warnings == ()


def test_rules_left_out_of_a_scan_cannot_correlate():
    result = scan(CORRELATION / "positive", Config(), (IAM_WILDCARD_RULE,))

    assert [f.rule_id for f in result.findings] == ["RR006"]
    assert result.correlated == ()


@pytest.mark.parametrize(
    ("name", "rule_ids"),
    [("key_only", ["RR001"]), ("policy_only", ["RR006"]), ("key_and_safe_policy", ["RR001"])],
)
def test_no_correlation_without_both_halves(name, rule_ids):
    result = scan(CORRELATION / name, Config())

    assert [f.rule_id for f in result.findings] == rule_ids
    assert result.correlated == ()
    assert result.warnings == ()


def test_raising_correlation_warns_and_keeps_findings(monkeypatch):
    def fail(findings):
        raise ValueError("made-up-secret-value")

    monkeypatch.setattr(correlate, "CORRELATIONS", (fail,))

    result = scan(CORRELATION / "positive", Config())

    assert result.warnings == ("correlation failed: ValueError",)
    assert [f.rule_id for f in result.findings] == ["RR001", "RR006"]
    assert result.correlated == ()
