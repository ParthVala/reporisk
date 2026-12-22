"""Secret detection (RR001-RR003): for now RR001 and RR002, and the helpers that redact snippets."""

from __future__ import annotations

import re
from collections.abc import Iterator

from reporisk.config import Config
from reporisk.models import Finding, Location, Severity, make_finding
from reporisk.rules.base import Rule
from reporisk.walker import SourceFile

MASK = "****"
MAX_SNIPPET_LENGTH = 200

KEY_ID_PATTERN = re.compile(r"\b(AKIA|ASIA)[A-Z2-7]{16}\b")

# For names, which are stricter than lines: no `\b`, so `prod_AKIA...` is caught too.
NAME_KEY_ID_PATTERN = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{8,}")

# A secret-like name, `=` or `:`, then its value: a quoted literal, else the rest of the line.
# Looser than what gets reported, because hiding too much is the safe mistake. A name is only
# tried from its first character, which keeps very long lines fast.
ASSIGNMENT_PATTERN = re.compile(
    r"""
    (?<![\w.-])
    (?=[\w.-]*?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key))
    [\w.-]++
    [\\"'\]]*+ \s*+             # the end of a quoted or subscripted name
    (?::=|=>|==|!=|=|:) \s*+
    (?: "(?P<double>(?:\\.|[^"\\])+)"
      | '(?P<single>(?:\\.|[^'\\])+)'
      | (?P<bare>\S.*)
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)


PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:(?:(?P<type>RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY"
    r"|(?P<pgp>PGP) PRIVATE KEY BLOCK)-----"
)
# How the message names each type. None is a header with no type in it.
PRIVATE_KEY_TYPES = {
    "RSA": "RSA",
    "EC": "EC",
    "DSA": "DSA",
    "OPENSSH": "OpenSSH",
    "ENCRYPTED": "encrypted PKCS#8",
    "PGP": "PGP",
    None: "PKCS#8",
}


def redact(value: str) -> str:
    """Mask a secret, keeping the first and last 4 characters only if it's 20 or longer."""
    if len(value) < 20:
        return MASK
    return value[:4] + MASK + value[-4:]


def _redact_line(line: str) -> str:
    """Mask every secret on a line, then cap its length. Snippets must go through this."""
    line = line.rstrip("\r")
    pieces: list[str] = []
    end = 0
    for start, stop in _secret_spans(line):
        pieces += [line[end:start], _mask_span(line[start:stop])]
        end = stop
    pieces.append(line[end:])
    # Cap last: cutting first could leave part of a secret that no longer matches.
    return "".join(pieces)[:MAX_SNIPPET_LENGTH]


def _secret_spans(line: str) -> list[tuple[int, int]]:
    """Where the secrets on a line are, in order, with overlapping spans merged."""
    spans = [match.span() for match in KEY_ID_PATTERN.finditer(line)]
    # lastgroup names whichever of the three value groups matched.
    spans += [match.span(match.lastgroup) for match in ASSIGNMENT_PATTERN.finditer(line)]
    merged: list[tuple[int, int]] = []
    for start, stop in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(stop, merged[-1][1]))
        else:
            merged.append((start, stop))
    return merged


def _mask_span(text: str) -> str:
    """Redact one span. Anything but a single token is hidden completely.

    The ends of a longer expression can be the ends of a short secret inside it.
    """
    if re.search(r"""[\s"']""", text):
        return MASK
    return redact(text)


def _redact_name(name: str) -> str:
    """A block name that is safe to print: the name itself, or the mask for all of it.

    Stricter than `_redact_line`, which only knows key IDs and assignments: a name
    that merely looks like it could be a secret is hidden.
    """
    # Characters no Terraform identifier has, such as `/` or a space.
    if not re.fullmatch(r"[\w-]+", name) or NAME_KEY_ID_PATTERN.search(name):
        return MASK
    # One long run with no separator is more likely a token than words.
    if any(len(part) >= 16 for part in re.split(r"[_-]", name)):
        return MASK
    # URL-safe tokens can contain `_` and `-`, but mix all three of these.
    mixed = all(re.search(kind, name) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
    return MASK if len(name) >= 20 and mixed else name


def _numbered_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (line number, line), counting from 1.

    Splits on "\\n" only: str.splitlines() also splits on form feeds and other
    characters, which would shift the line numbers.
    """
    yield from enumerate(text.split("\n"), start=1)


def _check_access_key(source: SourceFile, config: Config) -> Iterator[Finding]:
    """RR001: one finding per AWS access key ID."""
    for number, line in _numbered_lines(source.text):
        for match in KEY_ID_PATTERN.finditer(line):
            # The key ID alone: a bare secret key elsewhere on the line wouldn't be masked.
            masked = _redact_line(match.group())
            yield make_finding(
                rule_id=ACCESS_KEY_RULE.id,
                title=ACCESS_KEY_RULE.title,
                severity=ACCESS_KEY_RULE.severity,
                location=Location(source.rel_path, number, match.start() + 1),
                message=f"AWS access key ID committed ({masked}).",
                snippet=masked,
            )


def _check_private_key(source: SourceFile, config: Config) -> Iterator[Finding]:
    """RR002: one finding per private key header."""
    for number, line in _numbered_lines(source.text):
        for match in PRIVATE_KEY_PATTERN.finditer(line):
            key_type = PRIVATE_KEY_TYPES[match["type"] or match["pgp"]]
            yield make_finding(
                rule_id=PRIVATE_KEY_RULE.id,
                title=PRIVATE_KEY_RULE.title,
                severity=PRIVATE_KEY_RULE.severity,
                location=Location(source.rel_path, number, match.start() + 1),
                message=f"Private key committed ({key_type}).",
                # The header alone: the key body can be on the same line.
                snippet=_redact_line(match.group()),
            )


ACCESS_KEY_RULE = Rule(
    id="RR001",
    title="AWS access key ID",
    severity=Severity.CRITICAL,
    description="An AWS access key ID in a file in the repository.",
    remediation="Deactivate and rotate the key, then remove it from the repository and history.",
    check=_check_access_key,
)


PRIVATE_KEY_RULE = Rule(
    id="RR002",
    title="Private key material",
    severity=Severity.CRITICAL,
    description="A private key header in a file in the repository.",
    remediation="Replace the key pair, remove the key from the repository and its git history.",
    check=_check_private_key,
)
