from pathlib import Path

import pytest

from reporisk.parsers.terraform import (
    TerraformBlock,
    is_unknown,
    literal_int,
    literal_str,
    literal_strs,
    nested_blocks,
    parse_terraform,
)

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


def parse_fixture(name):
    blocks, error = parse_terraform((FIXTURES / name).read_text())
    assert error is None
    return blocks


# Parsing and structure


def test_resource_and_data_blocks():
    assert parse_fixture("resource_and_data.tf") == [
        TerraformBlock("resource", "aws_security_group", "web", 3, {"name": "fake-web"}),
        TerraformBlock("data", "aws_iam_policy_document", "read", 7, {"version": "2012-10-17"}),
    ]


def test_same_type_blocks_get_their_own_lines():
    blocks = parse_fixture("same_type.tf")
    assert [(b.kind, b.name, b.line) for b in blocks] == [
        ("resource", "first", 2),
        ("data", "between", 6),
        ("resource", "second", 10),
        ("resource", "third", 18),
    ]


def test_scalar_values():
    [block] = parse_fixture("scalars.tf")
    assert block.body == {
        "engine": "postgres",
        "port": 22,
        "publicly_accessible": True,
        "multi_az": False,
    }
    # == alone would accept 1 for True, so check the types too.
    assert type(block.body["port"]) is int
    assert type(block.body["publicly_accessible"]) is bool
    assert type(block.body["multi_az"]) is bool


@pytest.mark.parametrize(
    "name, ports",
    [("single", [22]), ("several", [22, 3389]), ("attribute", [22, 443])],
)
def test_nested_ingress_forms(name, ports):
    blocks = {b.name: b for b in parse_fixture("nested.tf")}
    assert nested_blocks(blocks[name].body, "ingress") == [{"from_port": p} for p in ports]


def test_comments_not_in_body():
    [block] = parse_fixture("comments.tf")
    assert block.body == {"name": "fake-web", "ingress": [{"from_port": 22}]}


def test_other_top_level_blocks_ignored():
    assert parse_fixture("other_blocks.tf") == []


@pytest.mark.parametrize("text", ["", (FIXTURES / "comment_only.tf").read_text()])
def test_no_blocks_no_error(text):
    assert parse_terraform(text) == ([], None)


# Unknown values


@pytest.mark.parametrize(
    "attribute, unknown",
    [
        ("from_var", True),
        ("from_template", True),
        ("from_partial", True),
        ("from_local", True),
        ("from_resource", True),
        ("plain", False),
        ("number", False),
        ("flag", False),
    ],
)
def test_is_unknown(attribute, unknown):
    [block] = parse_fixture("unknown_values.tf")
    assert is_unknown(block.body[attribute]) is unknown


@pytest.mark.parametrize(
    "value, expected",
    [
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("", ""),
        ("${var.x}", None),
        ("prefix-${var.x}", None),
        (22, None),
        (True, None),
        (["10.0.0.0/8"], None),
    ],
)
def test_literal_str(value, expected):
    assert literal_str(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        (["10.0.0.0/8", "${var.x}", "::/0"], ["10.0.0.0/8", "::/0"]),
        (["${var.x}", "${local.y}"], []),
        ([], []),
        ("s3:*", ["s3:*"]),
        ("${var.x}", []),
        ([22, True, "s3:*"], ["s3:*"]),
        (None, []),
    ],
)
def test_literal_strs(value, expected):
    assert literal_strs(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        (22, 22),
        ("22", 22),
        (-1, -1),
        ("-1", -1),
        (True, None),
        (False, None),
        ("${var.p}", None),
        ("ssh", None),
        ("", None),
        ("2.5", None),
        (None, None),
    ],
)
def test_literal_int(value, expected):
    result = literal_int(value)
    assert result == expected
    assert type(result) is type(expected)


def test_variable_default_is_not_used():
    # A documented false negative: the default is 0.0.0.0/0, but nothing is resolved.
    [block] = parse_fixture("variable_default.tf")
    [ingress] = nested_blocks(block.body, "ingress")
    assert literal_strs(ingress["cidr_blocks"]) == []


def test_dynamic_ingress_is_not_an_ingress_block():
    [block] = parse_fixture("dynamic_ingress.tf")
    assert nested_blocks(block.body, "ingress") == []


def test_nested_blocks_missing():
    assert nested_blocks({"name": "fake-web"}, "ingress") == []


def test_nested_blocks_unknown():
    [block] = parse_fixture("unknown_ingress.tf")
    assert nested_blocks(block.body, "ingress") == []
