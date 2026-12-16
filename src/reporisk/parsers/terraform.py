"""Thin wrapper around python-hcl2 for reading .tf files."""

from dataclasses import dataclass

import hcl2

BLOCK_KINDS = ("resource", "data")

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


def parse_terraform(text: str) -> tuple[list[TerraformBlock], str | None]:
    """Return the top-level resource and data blocks in text, in source order."""
    tree = hcl2.parses_to_tree(text)
    data = hcl2.serialize(
        hcl2.transform(tree, discard_comments=True), serialization_options=_OPTIONS
    )
    blocks = [block for kind in BLOCK_KINDS for block in _blocks_of_kind(tree, data, kind)]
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
        if digits.isascii() and digits.isdigit():
            return int(value)
    return None
