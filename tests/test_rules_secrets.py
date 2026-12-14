from pathlib import Path

import pytest

from reporisk.rules.secrets import _numbered_lines, _redact_line, redact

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
