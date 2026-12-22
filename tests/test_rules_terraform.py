import time
from pathlib import Path

import pytest
from rich.console import Console

from reporisk.config import Config
from reporisk.engine import scan
from reporisk.models import Severity
from reporisk.reporters.json import render as render_json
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


def every(label):
    return f"{label} allows every action on every resource."


# The block header and the message of each finding in rr006_positive.tf.
JSONENCODED = 'resource "aws_iam_policy" "jsonencoded"'
BESIDE_UNKNOWN = 'resource "aws_iam_policy" "beside_unknown"'
INDENTED = 'resource "aws_iam_role_policy" "indented_heredoc"'
QUOTED = 'resource "aws_iam_user_policy" "quoted_string"'
ONE_LINE = 'resource "aws_iam_group_policy" "two_on_one_line"'
INLINE = 'resource "aws_iam_role" "inline"'
DOCUMENT = 'data "aws_iam_policy_document" "documented"'

WILDCARDS = [
    (JSONENCODED, every('IAM policy "jsonencoded" statement #2')),
    (BESIDE_UNKNOWN, every('IAM policy "beside_unknown" statement #2')),
    (INDENTED, every('IAM policy "indented_heredoc" statement #1')),
    (QUOTED, every('IAM policy "quoted_string" statement #1')),
    (ONE_LINE, every('IAM policy "two_on_one_line" statement #1')),
    (ONE_LINE, every('IAM policy "two_on_one_line" statement #2')),
    (INLINE, every('IAM role "inline" inline policy #2 statement #1')),
    (DOCUMENT, every('Policy document "documented" statement #1')),
    (DOCUMENT, every('Policy document "documented" statement #3')),
]


def test_rr006_reports_each_full_wildcard_statement():
    findings = check_fixture("RR006", "rr006_positive.tf")

    assert [f.message for f in findings] == [message for _, message in WILDCARDS]
    for finding, (header, _) in zip(findings, WILDCARDS, strict=True):
        line = header_line("rr006_positive.tf", header + " {")
        assert (finding.location.path, finding.location.line) == ("rr006_positive.tf", line)
        assert finding.location.column == 1
        assert finding.snippet == header
        assert finding.severity == Severity.HIGH
        assert finding.risk_score == 7


def test_rr006_ignores_near_misses_and_unknown_values():
    assert check_fixture("RR006", "rr006_negative.tf") == []


def test_rr006_header_snippet_and_message_are_redacted():
    # Built from parts so that no key ID is written out in this file.
    key_id = "AKIA" + "A" * 16
    text = (
        f'data "aws_iam_policy_document" "{key_id}" {{\n'
        '  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}\n'
    )

    [finding] = check("RR006", text)

    assert key_id not in finding.snippet
    assert key_id not in finding.message


def test_rr006_returns_nothing_for_a_broken_file():
    assert check_fixture("RR006", "broken_token.tf") == []


def test_rr006_is_registered_as_high_for_tf_files_only():
    assert rule("RR006").severity == Severity.HIGH
    assert rule_applies(rule("RR006"), SourceFile(Path("a.tf"), "a.tf", ""))
    assert not rule_applies(rule("RR006"), SourceFile(Path("a.txt"), "a.txt", ""))


def test_scan_reports_wildcard_policies():
    result = scan(FIXTURES, Config())
    console = Console(width=200)
    with console.capture() as capture:
        render(result, console)

    found = [f for f in result.findings if f.rule_id == "RR006"]
    assert [f.message for f in found if f.location.path == "rr006_positive.tf"] == [
        message for _, message in WILDCARDS
    ]
    assert "rr006_negative.tf" not in {f.location.path for f in found}
    assert "RR006" in capture.get()
    assert "MadeUp" not in capture.get()


def test_rr006_is_fast_on_a_very_long_line():
    # About 1 MB: near misses repeated many times, then wildcards on the same line.
    near_miss = '{"Effect":"Allow","Action":"s3:*","Resource":["*","${var.a["b"]}"]},'
    wildcard = '{"Effect":"Allow","Action":"*","Resource":"*"},'
    statements = (near_miss * 12_000 + wildcard * 2_000).rstrip(",")
    text = (
        'resource "aws_iam_policy" "long" {\n  policy = <<EOT\n'
        f'{{"Statement":[{statements}]}}\nEOT\n}}\n'
    )
    assert len(text) > 900_000

    start = time.perf_counter()
    findings = check("RR006", text)

    assert time.perf_counter() - start < 30
    assert len(findings) == 2_000


# Secret-shaped values, built from parts so that none is written out in this file.
BARE_SECRET = "wJalr" + "XUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"
KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
KEY_HEADER = "-----BEGIN " + "PRIVATE KEY-----"
KEY_BODY = "MIIEFAKE" + "BODY0000"
LONG_TOKEN = "q7Rk2mZp" * 4
URL_SAFE_TOKEN = "aB3x_Yz9-" * 4

# For each rule: the block kind and type, a body that fires, and the message.
BLOCKS = {
    "RR005": (
        "resource",
        "aws_security_group",
        '  ingress {\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        'Security group "{}" ingress #1 is open to 0.0.0.0/0 on all ports.',
    ),
    "RR006": (
        "data",
        "aws_iam_policy_document",
        '  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}\n',
        'Policy document "{}" statement #1 allows every action on every resource.',
    ),
}

AROUND_HEADER = {
    "comment_before": f"/* {BARE_SECRET} */ {{header}} {{{{",
    "comment_after_labels": f"{{header}} /* {BARE_SECRET} */ {{{{",
    "private_key_body": f"/* {KEY_HEADER} {KEY_BODY} */ {{header}} {{{{",
}

SECRET_NAMES = {
    "bare_secret": BARE_SECRET,
    "key_id_after_underscore": f"prod_{KEY_ID}",
    "key_id_glued_to_letters": f"prod{KEY_ID}x",
    "long_token": f"web_{LONG_TOKEN}",
    "url_safe_token": URL_SAFE_TOKEN,
    "private_key_text": f"{KEY_HEADER} {KEY_BODY}",
}


@pytest.mark.parametrize("opening", AROUND_HEADER.values(), ids=AROUND_HEADER)
@pytest.mark.parametrize("rule_id", BLOCKS)
def test_header_snippet_ignores_text_around_the_header(rule_id, opening):
    kind, block_type, body, message = BLOCKS[rule_id]
    header = f'{kind} "{block_type}" "web"'

    [finding] = check(rule_id, opening.format(header=header) + "\n" + body)

    assert finding.snippet == header
    assert finding.message == message.format("web")


@pytest.mark.parametrize("name", SECRET_NAMES.values(), ids=SECRET_NAMES)
@pytest.mark.parametrize("rule_id", BLOCKS)
def test_secret_shaped_block_name_is_masked(rule_id, name):
    kind, block_type, body, message = BLOCKS[rule_id]

    [finding] = check(rule_id, f'{kind} "{block_type}" "{name}" {{\n{body}')

    assert finding.snippet == f'{kind} "{block_type}" "****"'
    assert finding.message == message.format("****")


@pytest.mark.parametrize("name", ["web", "allow-ssh_from_office_2", "AllowSsh", "prod_ASIA_region"])
@pytest.mark.parametrize("rule_id", BLOCKS)
def test_ordinary_block_names_are_kept(rule_id, name):
    kind, block_type, body, message = BLOCKS[rule_id]

    [finding] = check(rule_id, f'{kind} "{block_type}" "{name}" {{\n{body}')

    assert finding.snippet == f'{kind} "{block_type}" "{name}"'
    assert finding.message == message.format(name)


def test_reports_never_print_secrets_from_headers_or_names(tmp_path):
    text = ""
    for kind, block_type, body, _ in BLOCKS.values():
        header = f'{kind} "{block_type}" "web"'
        text += f"/* {BARE_SECRET} {KEY_BODY} */ {header} {{\n{body}"
        text += f'{kind} "{block_type}" "{BARE_SECRET}" {{\n{body}'
        text += f'{kind} "{block_type}" "prod_{KEY_ID}" {{\n{body}'
    (tmp_path / "main.tf").write_text(text)

    result = scan(tmp_path, Config())
    console = Console(width=200)
    with console.capture() as capture:
        render(result, console)
    reports = capture.get() + render_json(result)

    assert len(result.findings) == 6
    for secret in (BARE_SECRET, KEY_ID, KEY_BODY):
        assert secret not in reports


ONE_LINE_BLOCKS = {
    "RR005": 'resource "aws_security_group" "a" '
    '{ ingress = [{protocol="-1", cidr_blocks=["0.0.0.0/0"]}] }',
    "RR006": 'data "aws_iam_policy_document" "a" '
    '{ statement = [{actions=["*"], resources=["*"]}] }',
}


@pytest.mark.parametrize("rule_id", ONE_LINE_BLOCKS)
def test_many_blocks_on_one_line_are_fast(rule_id):
    text = " ".join([ONE_LINE_BLOCKS[rule_id]] * 4_000) + "\n"

    start = time.perf_counter()
    findings = check(rule_id, text)

    assert time.perf_counter() - start < 10
    assert len(findings) == 4_000


def test_a_policy_nested_too_deeply_does_not_stop_rr006(tmp_path):
    deep = '{"Statement":' + "[" * 200_000 + "]" * 200_000 + "}"
    wildcard = '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}'
    (tmp_path / "main.tf").write_text(
        "".join(
            f'resource "aws_iam_policy" "{name}" {{\n  policy = <<EOF\n{policy}\nEOF\n}}\n'
            for name, policy in (("deep", deep), ("wildcard", wildcard))
        )
    )

    result = scan(tmp_path, Config())

    assert result.warnings == ()
    [finding] = result.findings
    message = 'IAM policy "wildcard" statement #1 allows every action on every resource.'
    assert finding.message == message


def test_an_over_long_port_does_not_stop_rr005(tmp_path):
    group = (
        'resource "aws_security_group" "{name}" {{\n'
        "  ingress {{\n"
        '    protocol    = "tcp"\n'
        '    from_port   = "{port}"\n'
        '    to_port     = "22"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }}\n"
        "}}\n"
    )
    (tmp_path / "main.tf").write_text(
        group.format(name="huge", port="9" * 5000) + group.format(name="ssh", port="22")
    )

    result = scan(tmp_path, Config())

    assert result.warnings == ()
    [finding] = result.findings
    assert finding.message == 'Security group "ssh" ingress #1 is open to 0.0.0.0/0 on port 22.'
