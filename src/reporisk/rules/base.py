"""The record that describes one detection rule."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from reporisk.config import Config
from reporisk.models import Finding, Severity
from reporisk.walker import SourceFile


@dataclass(frozen=True)
class Rule:
    """One detection rule.

    `check` returns the findings for a single file, given the scan's config.
    `applies_to` says whether the rule should see a file at all; None means every
    file. `severity` is the rule's headline severity: each finding carries its own,
    which may be lower.
    """

    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    check: Callable[[SourceFile, Config], Iterable[Finding]]
    applies_to: Callable[[SourceFile], bool] | None = None


def rule_applies(rule: Rule, source: SourceFile) -> bool:
    """Whether `rule` should check `source`."""
    return rule.applies_to is None or rule.applies_to(source)
