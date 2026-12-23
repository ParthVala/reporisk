import shutil
from dataclasses import replace
from pathlib import Path

import hcl2
import pytest
from click.testing import CliRunner

from reporisk.cli import main
from reporisk.config import Config
from reporisk.engine import scan
from reporisk.parsers.terraform import (
    TerraformBlock,
    is_unknown,
    literal_int,
    literal_str,
    literal_strs,
    nested_blocks,
    parse_terraform,
    policy_document,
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


# Policy decoding


def policies(name):
    """The `policy` attribute of each block in a fixture, by block name."""
    return {b.name: b.body["policy"] for b in parse_fixture(name)}


READ_STATEMENT = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
READ_POLICY = {"Version": "2012-10-17", "Statement": [READ_STATEMENT]}


@pytest.mark.parametrize("name", ["plain", "indented"])
def test_policy_from_heredoc(name):
    assert policy_document(policies("policy_heredoc.tf")[name]) == READ_POLICY


def test_policy_from_indented_heredoc_with_escapes():
    value = policies("policy_heredoc_escapes.tf")["escapes"]
    assert policy_document(value) == {
        "Sid": 'say "hi"',
        "Path": "made\\up",
        "Note": "two\nlines",
    }


def test_policy_from_quoted_string():
    assert policy_document(policies("policy_quoted.tf")["quoted"]) == READ_POLICY


def test_policy_from_jsonencode():
    assert policy_document(policies("policy_jsonencode.tf")["encoded"]) == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "*",
                "Condition": {
                    "NumericLessThan": {"s3:max-keys": 10},
                    "Bool": {"aws:SecureTransport": True},
                },
            },
            {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
        ],
    }


@pytest.mark.parametrize("name", ["local_ref", "merged", "data_ref", "var_ref"])
def test_policy_unknown(name):
    assert policy_document(policies("policy_unknown.tf")[name]) is None


def test_policy_broken_json():
    assert policy_document(policies("policy_broken.tf")["broken"]) is None


@pytest.mark.parametrize("value", ["", "[]", "null", "22", '"text"', None, 22, ["{}"], {}])
def test_policy_not_an_object(value):
    assert policy_document(value) is None


@pytest.mark.parametrize("name", ["heredoc", "indented", "quoted", "encoded"])
def test_policy_unknown_value_does_not_hide_literal_ones(name):
    # The raw value contains `${`, so checking is_unknown before decoding would
    # throw away the literal Action "*".
    document = policy_document(policies("policy_mixed.tf")[name])
    assert document is not None
    admin, read = document["Statement"]

    assert literal_str(admin["Action"]) == "*"
    assert literal_str(admin["Resource"]) == "*"
    assert literal_str(read["Action"]) == "s3:GetObject"
    assert is_unknown(read["Resource"])
    assert literal_str(read["Resource"]) is None


@pytest.mark.parametrize(
    "name",
    [
        "index_heredoc",
        "index_indented",
        "index_quoted",
        "braces_heredoc",
        "braces_indented",
        "nested_interpolation",
    ],
)
def test_policy_interpolation_does_not_hide_literal_ones(name):
    # Quotes inside `${...}` make the raw text invalid JSON.
    document = policy_document(policies("policy_interpolations.tf")[name])
    assert document is not None
    admin, read = document["Statement"]

    assert literal_str(admin["Action"]) == "*"
    assert literal_str(admin["Resource"]) == "*"
    assert literal_str(read["Action"]) == "s3:GetObject"
    assert is_unknown(read["Resource"])


def test_policy_wildcard_inside_interpolation_is_unknown():
    document = policy_document(policies("policy_interpolations.tf")["star_inside"])
    assert document is not None
    [statement] = document["Statement"]
    assert is_unknown(statement["Action"])
    assert literal_strs(statement["Action"]) == []


def test_policy_interpolated_keys_do_not_collide():
    document = policy_document(policies("policy_interpolations.tf")["two_keys"])
    assert document is not None
    assert sorted(document.values()) == ["one", "two"]
    assert all(is_unknown(key) for key in document)


@pytest.mark.parametrize("name", ["unclosed_heredoc", "unclosed_indented"])
def test_policy_unclosed_interpolation(name):
    assert policy_document(policies("policy_interpolations.tf")[name]) is None


@pytest.mark.parametrize(
    "name, actions", [("one", ["s3:GetObject"]), ("two", ["s3:GetObject", "s3:ListBucket"])]
)
def test_policy_document_statements_are_a_list(name, actions):
    blocks = {b.name: b for b in parse_fixture("policy_statements.tf")}
    assert nested_blocks(blocks[name].body, "statement") == [
        {"actions": [action], "resources": ["*"]} for action in actions
    ]


# Errors and engine integration


@pytest.mark.parametrize(
    "name, error",
    [
        ("broken_token.tf", "UnexpectedToken at line 3, column 10"),
        ("broken_unclosed.tf", "UnexpectedToken at line 4, column 1"),
        ("broken_string.tf", "UnexpectedToken at line 3, column 11"),
    ],
)
def test_syntax_error(name, error):
    assert parse_terraform((FIXTURES / name).read_text()) == ([], error)


@pytest.fixture
def parsed_texts(monkeypatch):
    """The texts handed to hcl2's parser, in order, starting from an empty cache."""
    texts = []
    real = hcl2.parses_to_tree

    def spy(text):
        texts.append(text)
        return real(text)

    parse_terraform.cache_clear()
    monkeypatch.setattr(hcl2, "parses_to_tree", spy)
    yield texts
    parse_terraform.cache_clear()


def test_error_without_a_position_is_only_the_type(monkeypatch):
    def fail(text):
        raise RuntimeError("made-up-secret-value")

    parse_terraform.cache_clear()
    monkeypatch.setattr(hcl2, "parses_to_tree", fail)
    try:
        assert parse_terraform("# FAKE\n") == ([], "RuntimeError")
    finally:
        parse_terraform.cache_clear()


def test_error_never_contains_file_content(tmp_path):
    text = (FIXTURES / "broken_with_key.tf").read_text()
    key = text.split("@")[1].strip()
    # Guard: hcl2's own message does quote the key, so the assertions below mean something.
    with pytest.raises(Exception) as raised:
        hcl2.parses_to_tree(text)
    assert key in str(raised.value)

    assert parse_terraform(text) == ([], "UnexpectedToken at line 2, column 7")

    shutil.copy(FIXTURES / "broken_with_key.tf", tmp_path / "main.tf")
    result = CliRunner().invoke(main, ["scan", str(tmp_path)])
    assert "could not parse main.tf" in result.output
    assert key not in result.output


def test_broken_file_warns_once_and_scan_continues(tmp_path, monkeypatch, fake_rule):
    monkeypatch.setattr("reporisk.rules.registry.RULES", (fake_rule,))
    shutil.copy(FIXTURES / "broken_token.tf", tmp_path / "main.tf")
    (tmp_path / "other.txt").write_text("FAKE_MARKER\n")

    result = CliRunner().invoke(main, ["scan", str(tmp_path)])

    assert result.exit_code == 2
    assert result.output.count("could not parse") == 1
    assert "could not parse main.tf: UnexpectedToken at line 3, column 10" in result.output
    assert "other.txt" in result.output
    assert "found the marker" in result.output


def two_parsing_rules(fake_rule):
    def check(source, config):
        parse_terraform(source.text)
        return []

    return (replace(fake_rule, check=check), replace(fake_rule, id="TEST002", check=check))


@pytest.mark.parametrize(
    "name, warnings",
    [
        ("resource_and_data.tf", ()),
        ("broken_token.tf", ("could not parse main.tf: UnexpectedToken at line 3, column 10",)),
    ],
)
def test_parsed_once_per_scan(tmp_path, fake_rule, parsed_texts, name, warnings):
    shutil.copy(FIXTURES / name, tmp_path / "main.tf")

    result = scan(tmp_path, Config(), two_parsing_rules(fake_rule))

    assert parsed_texts == [(FIXTURES / name).read_text()]
    assert result.warnings == warnings


@pytest.mark.parametrize("name", ["notes.txt", "main.tf.json", "prod.tfvars", "main.tf.bak"])
def test_other_files_are_never_parsed(tmp_path, parsed_texts, name):
    shutil.copy(FIXTURES / "broken_token.tf", tmp_path / name)

    result = scan(tmp_path, Config(), ())

    assert result.files_scanned == 1
    assert parsed_texts == []
    assert result.warnings == ()


@pytest.mark.parametrize("value", ["9" * 5000, "-" + "9" * 5000], ids=["positive", "negative"])
def test_literal_int_treats_an_over_long_number_as_unknown(value):
    assert literal_int(value) is None


def test_policy_nested_too_deeply_is_unknown():
    assert policy_document("[" * 200_000 + "]" * 200_000) is None
