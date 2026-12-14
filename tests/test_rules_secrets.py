import time
from pathlib import Path

import pytest
from rich.console import Console

from reporisk.config import Config
from reporisk.engine import scan
from reporisk.models import Severity
from reporisk.reporters.text import render
from reporisk.rules.registry import RULES
from reporisk.rules.secrets import (
    KEY_ID_PATTERN,
    _numbered_lines,
    _redact_line,
    redact,
)
from reporisk.walker import SourceFile

FIXTURES = Path(__file__).parent / "fixtures" / "secrets"


def fixture_lines(name):
    """A fixture's lines, without its comment lines."""
    text = (FIXTURES / name).read_text()
    return [line for line in text.splitlines() if not line.startswith("#")]


# The expected output for each line of redact_lines.txt, in order.
REDACTED = [
    "key AKIA****MPLE here",
    "AKIA****MPLE ASIA****Y234",
    "aws_access_key_id = AKIA****MPLE",
    "aws_secret_access_key = wJal****EKEY",
    'AKIA****MPLE aws_secret_access_key="wJal****EKEY"',
    'password = "****"',
    "DB_PASSWORD: Zq8v****tion",
    "export API_TOKEN=****",
    '{"client_secret": "Zq8v****Up01", "user": "bob"}',
    "password: ****",
    "api_key = ****",
    "passwd = ****",
    "secret = ****",
]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("abcdefghijklmnopqrst", "abcd****qrst"),
        ("abcdefghijklmnopqrstuvwxyz0123456789ABCD", "abcd****ABCD"),
        ("abcdefghijklmnopqrs", "****"),
        ("a", "****"),
        ("", "****"),
    ],
)
def test_redact(value, expected):
    assert redact(value) == expected


@pytest.mark.parametrize(
    ("line", "expected"), list(zip(fixture_lines("redact_lines.txt"), REDACTED, strict=True))
)
def test_redact_line_masks_secrets(line, expected):
    assert _redact_line(line) == expected


@pytest.mark.parametrize(
    "line",
    [
        "",
        "total = price * quantity",
        "Reset your password in the settings page.",
        "def get_token():",
    ],
)
def test_redact_line_leaves_other_lines_alone(line):
    assert _redact_line(line) == line


def test_redact_line_drops_a_trailing_carriage_return():
    line = fixture_lines("redact_lines.txt")[2]

    assert _redact_line(line + "\r") == "aws_access_key_id = AKIA****MPLE"


def test_redact_line_caps_the_length():
    assert _redact_line("a" * 300) == "a" * 200


def test_redact_line_redacts_before_capping():
    # The key ID straddles the cap, so capping first would leave part of it unmasked.
    line = "a" * 190 + " " + fixture_lines("redact_lines.txt")[0]

    assert _redact_line(line) == "a" * 190 + " key AKIA*"


def test_numbered_lines_counts_from_1():
    assert list(_numbered_lines("a\nb\n\nc")) == [(1, "a"), (2, "b"), (3, ""), (4, "c")]


def test_numbered_lines_splits_on_newline_only():
    text = "a\r\nb\x0cc d\re"

    assert list(_numbered_lines(text)) == [(1, "a\r"), (2, "b\x0cc d\re")]


def run_rule(rule_id, name):
    """One registered rule's findings for one fixture."""
    [rule] = [rule for rule in RULES if rule.id == rule_id]
    path = FIXTURES / name
    return list(rule.check(SourceFile(path, name, path.read_text()), Config()))


def header(label):
    # Built here so that no private key header is written out in this file.
    return f"-----BEGIN {label}-----"


# Line, column, header label and the key type named in the message, for rr002_positive.txt.
PRIVATE_KEYS = [
    (2, 1, "RSA PRIVATE KEY", "RSA"),
    (5, 1, "EC PRIVATE KEY", "EC"),
    (8, 1, "DSA PRIVATE KEY", "DSA"),
    (11, 1, "OPENSSH PRIVATE KEY", "OpenSSH"),
    (14, 1, "ENCRYPTED PRIVATE KEY", "encrypted PKCS#8"),
    (17, 1, "PRIVATE KEY", "PKCS#8"),
    (20, 1, "PGP PRIVATE KEY BLOCK", "PGP"),
    (23, 18, "PRIVATE KEY", "PKCS#8"),
    (24, 3, "RSA PRIVATE KEY", "RSA"),
    (24, 38, "EC PRIVATE KEY", "EC"),
]


def test_rr002_reports_one_finding_per_header():
    findings = run_rule("RR002", "rr002_positive.txt")

    assert [(f.location.line, f.location.column, f.message) for f in findings] == [
        (line, column, f"Private key committed ({kind}).") for line, column, _, kind in PRIVATE_KEYS
    ]
    assert {f.location.path for f in findings} == {"rr002_positive.txt"}


def test_rr002_snippet_is_the_header_only():
    findings = run_rule("RR002", "rr002_positive.txt")

    assert [f.snippet for f in findings] == [header(label) for _, _, label, _ in PRIVATE_KEYS]


def test_rr002_findings_are_critical():
    findings = run_rule("RR002", "rr002_positive.txt")

    assert {(f.rule_id, f.severity, f.risk_score) for f in findings} == {
        ("RR002", Severity.CRITICAL, 9)
    }


def test_rr002_never_quotes_the_key_body():
    findings = run_rule("RR002", "rr002_positive.txt")

    assert findings
    assert all("MadeUp" not in f.message + f.snippet for f in findings)


def test_rr002_ignores_public_keys_certificates_and_prose():
    assert run_rule("RR002", "rr002_negative.txt") == []


def test_rr002_is_registered_as_critical():
    assert [rule.severity for rule in RULES if rule.id == "RR002"] == [Severity.CRITICAL]


def test_scan_reports_private_keys_without_their_bodies():
    result = scan(FIXTURES, Config())
    console = Console(width=200)
    with console.capture() as capture:
        render(result, console)

    assert len([f for f in result.findings if f.rule_id == "RR002"]) == len(PRIVATE_KEYS)
    assert result.warnings == ()
    assert "RR002" in capture.get()
    assert "MadeUp" not in capture.get()


# Line, column and redacted key ID, for rr001_positive.env.
ACCESS_KEYS = [
    (2, 19, "AKIA****MPLE"),
    (4, 20, "ASIA****3333"),
    (5, 6, "AKIA****4444"),
    (5, 27, "AKIA****5555"),
    (6, 11, "AKIA****2222"),
    (7, 24, "AKIA****6666"),
    (8, 1, "AKIA****7777"),
]


def test_rr001_reports_one_finding_per_key_id():
    findings = run_rule("RR001", "rr001_positive.env")

    assert [(f.location.line, f.location.column, f.message) for f in findings] == [
        (line, column, f"AWS access key ID committed ({masked}).")
        for line, column, masked in ACCESS_KEYS
    ]
    assert {f.location.path for f in findings} == {"rr001_positive.env"}


def test_rr001_snippet_is_the_redacted_key_id_only():
    findings = run_rule("RR001", "rr001_positive.env")

    assert [f.snippet for f in findings] == [masked for _, _, masked in ACCESS_KEYS]


def test_rr001_findings_are_critical():
    findings = run_rule("RR001", "rr001_positive.env")

    assert {(f.rule_id, f.severity, f.risk_score) for f in findings} == {
        ("RR001", Severity.CRITICAL, 9)
    }


def test_rr001_ignores_near_misses():
    assert run_rule("RR001", "rr001_negative.txt") == []


def test_rr001_is_registered_as_critical():
    assert [rule.severity for rule in RULES if rule.id == "RR001"] == [Severity.CRITICAL]


def test_scan_reports_access_keys_without_raw_values():
    result = scan(FIXTURES, Config())
    console = Console(width=200)
    with console.capture() as capture:
        render(result, console)

    text = (FIXTURES / "rr001_positive.env").read_text()
    lines = fixture_lines("rr001_positive.env")
    key_ids = [match.group() for match in KEY_ID_PATTERN.finditer(text)]
    # The secret access keys: after the "=" on one line, after the space on another.
    secrets = [lines[1].split("=")[1], lines[-1].split()[1]]
    found = [
        f
        for f in result.findings
        if f.rule_id == "RR001" and f.location.path == "rr001_positive.env"
    ]

    assert len(found) == len(key_ids) == len(ACCESS_KEYS)
    assert result.warnings == ()
    assert "RR001" in capture.get()
    assert all(value not in capture.get() for value in [*key_ids, *secrets])


def test_rr001_is_fast_on_a_very_long_line(tmp_path):
    # Built from parts so that no key ID is written out in this file.
    near_miss = "AKIA" + "A" * 15
    key_id = "AKIA" + "A" * 16
    text = f"{near_miss} " * 50_000 + key_id
    [rule] = [rule for rule in RULES if rule.id == "RR001"]
    source = SourceFile(tmp_path / "long.txt", "long.txt", text)

    start = time.perf_counter()
    findings = list(rule.check(source, Config()))

    assert time.perf_counter() - start < 5
    assert [f.location.column for f in findings] == [len(text) - len(key_id) + 1]
