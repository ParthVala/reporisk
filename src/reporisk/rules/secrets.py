"""Secret detection (RR001-RR003): for now, the helpers that keep secrets out of reports."""

from __future__ import annotations

import re
from collections.abc import Iterator

MASK = "****"
MAX_SNIPPET_LENGTH = 200

KEY_ID_PATTERN = re.compile(r"\b(AKIA|ASIA)[A-Z2-7]{16}\b")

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


def _numbered_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (line number, line), counting from 1.

    Splits on "\\n" only: str.splitlines() also splits on form feeds and other
    characters, which would shift the line numbers.
    """
    yield from enumerate(text.split("\n"), start=1)
