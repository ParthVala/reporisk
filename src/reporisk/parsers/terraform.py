"""Thin wrapper around python-hcl2 for reading .tf files."""

import functools
import json
from dataclasses import dataclass

import hcl2

BLOCK_KINDS = ("resource", "data")
# Longer digit strings are unknown: int() raises ValueError on very long ones.
MAX_INT_DIGITS = 20

_OPTIONS = hcl2.SerializationOptions(
    strip_string_quotes=True,
    preserve_heredocs=False,
    explicit_blocks=False,
    with_comments=False,
)


@dataclass(frozen=True)
class TerraformBlock:
    kind: str
    type: str
    name: str
    line: int
    body: dict


def _header_lines(tree, kind: str) -> list[int]:
    """Start lines of the top-level blocks of one kind, in source order."""
    body = tree.children[0]
    return [
        node.meta.line
        for node in body.children
        if getattr(node, "data", None) == "block" and str(node.children[0].children[0]) == kind
    ]


def _blocks_of_kind(tree, data: dict, kind: str) -> list[TerraformBlock]:
    # hcl2 groups the dict by kind and keeps source order within a kind, so the
    # nth entry belongs to the nth header of that kind.
    blocks = []
    for line, entry in zip(_header_lines(tree, kind), data.get(kind, []), strict=True):
        [(block_type, named)] = entry.items()
        [(name, body)] = named.items()
        blocks.append(TerraformBlock(kind, block_type, name, line, body))
    return blocks


def _describe_error(error: Exception) -> str:
    # Only the type and position: str(error) can quote the file, secrets included.
    name = type(error).__name__
    line, column = getattr(error, "line", None), getattr(error, "column", None)
    if isinstance(line, int) and isinstance(column, int):
        return f"{name} at line {line}, column {column}"
    return name


@functools.lru_cache(maxsize=32)
def parse_terraform(text: str) -> tuple[list[TerraformBlock], str | None]:
    """Return (blocks, error): the top-level resource and data blocks, in source order.

    If text can't be parsed, blocks is empty and error says why. Results are cached,
    so the engine and every rule share one parse of a file. Don't modify them.
    """
    try:
        tree = hcl2.parses_to_tree(text)
        data = hcl2.serialize(
            hcl2.transform(tree, discard_comments=True), serialization_options=_OPTIONS
        )
        blocks = [block for kind in BLOCK_KINDS for block in _blocks_of_kind(tree, data, kind)]
    except Exception as error:
        return [], _describe_error(error)
    return sorted(blocks, key=lambda block: block.line), None


def nested_blocks(body: dict, name: str) -> list[dict]:
    """The nested blocks called name, such as every `ingress` in a security group.

    Empty if the block is missing or unknown (`ingress = var.rules`).
    """
    value = body.get(name, [])
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def is_unknown(value: object) -> bool:
    """True if value is, or contains, an expression we don't evaluate, like `${var.x}`."""
    return isinstance(value, str) and "${" in value


def literal_str(value: object) -> str | None:
    if not isinstance(value, str) or is_unknown(value):
        return None
    return value


def literal_strs(value: object) -> list[str]:
    """The literal strings in a string or a list. Unknown items are dropped."""
    items = value if isinstance(value, list) else [value]
    return [item for item in items if literal_str(item) is not None]


def literal_int(value: object) -> int | None:
    # bool is a subclass of int, and `true` is not a port number.
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        digits = value.removeprefix("-")
        if len(digits) <= MAX_INT_DIGITS and digits.isascii() and digits.isdigit():
            return int(value)
    return None


def _interpolation_end(text: str, start: int) -> int | None:
    """The index just past the `}` closing the `${` at start, or None if it's unclosed."""
    # What we're inside of, innermost last: "{" for braces, '"' for a string.
    open_ = ["{"]
    i = start + 2
    while i < len(text):
        if open_[-1] == '"':
            if text[i] == "\\":
                i += 1
            elif text[i] == '"':
                open_.pop()
            elif text.startswith("${", i):
                open_.append("{")
                i += 1
        elif text[i] in '{"':
            open_.append(text[i])
        elif text[i] == "}":
            open_.pop()
            if not open_:
                return i + 1
        i += 1
    return None


def _mask_interpolations(text: str) -> str | None:
    """text with each `${...}` replaced by a placeholder, or None if one is unclosed.

    An interpolation can contain quotes, which would break json.loads. Placeholders
    still look unknown to is_unknown, and are numbered so two keys can't collide.
    """
    parts, position = [], 0
    while (start := text.find("${", position)) != -1:
        end = _interpolation_end(text, start)
        if end is None:
            return None
        parts += [text[position:start], f"${{unknown{len(parts) // 2}}}"]
        position = end
    return "".join(parts) + text[position:]


def _json_value(text: str) -> object:
    masked = _mask_interpolations(text)
    if masked is None:
        return None
    try:
        return json.loads(masked)
    except (ValueError, RecursionError):  # RecursionError: nested too deeply.
        return None


def _unescape_indented_heredoc(text: str) -> str | None:
    """Undo hcl2's escaping of `\\` and `"` in the text of a `<<-` heredoc."""
    # The text is the inside of a JSON string literal, apart from its raw newlines,
    # which strict=False allows.
    try:
        return json.loads(f'"{text}"', strict=False)
    except ValueError:
        return None


def _jsonencode_argument(text: str) -> object:
    """The value inside `${jsonencode(...)}`, or None if text isn't one we can parse."""
    prefix, suffix = "${jsonencode(", ")}"
    if not (text.startswith(prefix) and text.endswith(suffix)):
        return None
    argument = text[len(prefix) : -len(suffix)]
    try:
        return hcl2.loads(f"x = {argument}\n", serialization_options=_OPTIONS).get("x")
    except Exception:
        return None


def policy_document(value: object) -> dict | None:
    """The policy in value: a JSON string, a heredoc or `jsonencode({...})`.

    None if the value is unknown or won't parse. The value is decoded before anything
    is checked for unknowns, because one `${var.arn}` inside a policy must not hide
    its literal statements. Callers read the values through the helpers above.
    """
    if not isinstance(value, str):
        return None
    document = _jsonencode_argument(value)
    if document is None:
        document = _json_value(value)
    if document is None:
        unescaped = _unescape_indented_heredoc(value)
        document = _json_value(unescaped) if unescaped is not None else None
    return document if isinstance(document, dict) else None
