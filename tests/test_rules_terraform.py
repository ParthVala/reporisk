import time
from pathlib import Path

from rich.console import Console

from reporisk.config import Config
from reporisk.engine import scan
from reporisk.models import Severity
from reporisk.reporters.text import render
from reporisk.rules.base import rule_applies
from reporisk.rules.registry import RULES
from reporisk.walker import SourceFile

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


def rule(rule_id):
    [found] = [rule for rule in RULES if rule.id == rule_id]
    return found


def check(rule_id, text, path="main.tf"):
    source = SourceFile(Path(path), path, text)
    return list(rule(rule_id).check(source, Config()))


def check_fixture(rule_id, name):
    return check(rule_id, (FIXTURES / name).read_text(), name)


def header_line(name, header):
    return (FIXTURES / name).read_text().split("\n").index(header) + 1


# The resource header and the message of each finding in rr005_positive.tf.
SSH = 'resource "aws_security_group" "ssh"'
EVERYTHING = 'resource "aws_security_group" "everything"'
RANGES = 'resource "aws_security_group" "ranges"'
RDP = 'resource "aws_security_group_rule" "rdp"'
V4 = 'resource "aws_vpc_security_group_ingress_rule" "v4"'
V6 = 'resource "aws_vpc_security_group_ingress_rule" "v6_all"'

OPEN_GROUPS = [
    (SSH, 'Security group "ssh" ingress #2 is open to 0.0.0.0/0 on port 22.'),
    (
        EVERYTHING,
        'Security group "everything" ingress #1 is open to 0.0.0.0/0, ::/0 on all ports.',
    ),
    (EVERYTHING, 'Security group "everything" ingress #2 is open to 0.0.0.0/0 on all ports.'),
    (RANGES, 'Security group "ranges" ingress #1 is open to ::/0 on port 22.'),
    (RANGES, 'Security group "ranges" ingress #2 is open to 0.0.0.0/0 on all ports.'),
    (RANGES, 'Security group "ranges" ingress #3 is open to 0.0.0.0/0 on port 3389.'),
    (RANGES, 'Security group "ranges" ingress #4 is open to 0.0.0.0/0 on ports 22, 3389.'),
    (RDP, 'Security group rule "rdp" is open to 0.0.0.0/0 on port 3389.'),
    (V4, 'Security group rule "v4" is open to 0.0.0.0/0 on port 22.'),
    (V6, 'Security group rule "v6_all" is open to ::/0 on all ports.'),
]


def test_rr005_reports_each_open_ingress_rule():
    findings = check_fixture("RR005", "rr005_positive.tf")

    assert [f.message for f in findings] == [message for _, message in OPEN_GROUPS]
    for finding, (header, _) in zip(findings, OPEN_GROUPS, strict=True):
        line = header_line("rr005_positive.tf", header + " {")
        assert (finding.location.path, finding.location.line) == ("rr005_positive.tf", line)
        assert finding.location.column == 1
        assert finding.snippet == header
        assert finding.severity == Severity.HIGH
        assert finding.risk_score == 7


def test_rr005_ignores_near_misses_and_unknown_values():
    assert check_fixture("RR005", "rr005_negative.tf") == []


def test_rr005_header_snippet_is_redacted():
    # Built from parts so that no key ID is written out in this file.
    key_id = "AKIA" + "A" * 16
    text = (
        f'resource "aws_vpc_security_group_ingress_rule" "{key_id}" {{\n'
        '  ip_protocol = "-1"\n  cidr_ipv4 = "0.0.0.0/0"\n}\n'
    )

    [finding] = check("RR005", text)

    assert key_id not in finding.snippet
    assert key_id not in finding.message


def test_rr005_returns_nothing_for_a_broken_file():
    assert check_fixture("RR005", "broken_token.tf") == []


def test_rr005_is_registered_as_high_for_tf_files_only():
    assert rule("RR005").severity == Severity.HIGH
    assert rule_applies(rule("RR005"), SourceFile(Path("a.tf"), "a.tf", ""))
    assert not rule_applies(rule("RR005"), SourceFile(Path("a.txt"), "a.txt", ""))


def test_scan_reports_open_security_groups_without_secrets():
    result = scan(FIXTURES, Config())
    console = Console(width=200)
    with console.capture() as capture:
        render(result, console)

    found = [f for f in result.findings if f.rule_id == "RR005"]
    assert {f.location.path for f in found} == {"rr005_positive.tf"}
    assert len(found) == len(OPEN_GROUPS)
    assert "RR005" in capture.get()
    assert "MadeUp" not in capture.get()


def test_rr005_is_fast_on_a_very_long_line():
    # About 1 MB: near misses repeated many times, then open rules on the same line.
    near_miss = '{protocol="tcp",from_port=23,to_port=23,cidr_blocks=["0.0.0.0/0"]},'
    open_rule = '{protocol="tcp",from_port=22,to_port=22,cidr_blocks=["0.0.0.0/0"]},'
    ingress = near_miss * 12_000 + open_rule * 2_000
    text = f'resource "aws_security_group" "long" {{ ingress = [{ingress}] }}\n'
    assert len(text) > 900_000

    start = time.perf_counter()
    findings = check("RR005", text)

    assert time.perf_counter() - start < 30
    assert len(findings) == 2_000
