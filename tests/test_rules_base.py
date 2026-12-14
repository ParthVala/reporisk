from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from reporisk.config import Config
from reporisk.models import Location, Severity, make_finding
from reporisk.rules.base import Rule, rule_applies
from reporisk.rules.registry import RULES
from reporisk.walker import SourceFile

METADATA = {
    "id": "TEST001",
    "title": "Test rule",
    "severity": Severity.HIGH,
    "description": "Flags every file.",
    "remediation": "Nothing to do.",
}


def flag_file(source, config):
    yield make_finding(
        rule_id="TEST001",
        title="Test rule",
        severity=Severity.HIGH,
        location=Location(source.rel_path, 1),
        message="found",
    )


def source_file(rel_path):
    return SourceFile(Path(rel_path), rel_path, "")


def test_rule_holds_metadata_and_runs_check():
    rule = Rule(**METADATA, check=flag_file)

    assert {name: getattr(rule, name) for name in METADATA} == METADATA
    assert [f.location.path for f in rule.check(source_file("app.py"), Config())] == ["app.py"]


def test_applies_to_defaults_to_none():
    assert Rule(**METADATA, check=flag_file).applies_to is None


def test_rule_is_frozen():
    rule = Rule(**METADATA, check=flag_file)

    with pytest.raises(FrozenInstanceError):
        rule.id = "OTHER"


def test_check_is_required():
    with pytest.raises(TypeError):
        Rule(**METADATA)


def test_rule_without_applies_to_applies_to_every_file():
    rule = Rule(**METADATA, check=flag_file)

    assert rule_applies(rule, source_file("app.py"))
    assert rule_applies(rule, source_file("infra/main.tf"))


@pytest.mark.parametrize(("rel_path", "expected"), [("infra/main.tf", True), ("app.py", False)])
def test_rule_applies_follows_applies_to(rel_path, expected):
    rule = Rule(**METADATA, check=flag_file, applies_to=lambda s: s.rel_path.endswith(".tf"))

    assert rule_applies(rule, source_file(rel_path)) is expected


def test_registry_is_a_tuple_of_rules():
    assert isinstance(RULES, tuple)
    assert all(isinstance(rule, Rule) for rule in RULES)


def test_registry_ids_are_unique():
    ids = [rule.id for rule in RULES]

    assert len(ids) == len(set(ids))
