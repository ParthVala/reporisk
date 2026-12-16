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
    """The nested blocks called name, such as every `ingress` in a security group."""
    return body.get(name, [])
