from pathlib import Path

import pytest

from reporisk.parsers.terraform import TerraformBlock, nested_blocks, parse_terraform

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
