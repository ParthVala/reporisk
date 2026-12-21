"""Run the rules over every file in a repository, then correlate the findings."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from reporisk.config import Config
from reporisk.correlate import correlate
from reporisk.models import Finding, ScanResult, make_scan_result
from reporisk.parsers.terraform import parse_terraform
from reporisk.rules.base import Rule, rule_applies
from reporisk.rules.registry import RULES
from reporisk.walker import UNREADABLE, Skipped, SourceFile, walk


def scan(root: Path, config: Config, rules: Sequence[Rule] = RULES) -> ScanResult:
    """Run every applicable rule on every file under `root`.

    A rule or correlation that raises, a path that can't be read, or a `.tf` file that
    can't be parsed becomes a warning and the scan carries on. Raises OSError if `root`
    itself can't be listed.
    """
    findings: list[Finding] = []
    skipped: list[tuple[str, str]] = []
    warnings: list[str] = []
    files_scanned = 0

    for item in walk(root, config):
        if isinstance(item, Skipped):
            if item.reason == UNREADABLE:
                warnings.append(f"could not read {item.rel_path}")
            else:
                skipped.append((item.rel_path, item.reason))
            continue
        files_scanned += 1
        _check_terraform_parses(item, warnings)
        for rule in rules:
            _run_rule(rule, item, config, findings, warnings)

    # The allowlist and suppressions (not built yet) must drop findings before this,
    # so that a suppressed key can't trigger a correlation.
    correlated = _correlate(findings, warnings)

    return make_scan_result(
        findings=findings,
        correlated=correlated,
        files_scanned=files_scanned,
        skipped=skipped,
        warnings=warnings,
    )


def _correlate(findings: list[Finding], warnings: list[str]) -> tuple[Finding, ...]:
    """The correlated findings, or none and a warning if correlating raises."""
    try:
        return correlate(findings)
    except Exception as error:
        # Only the type, as for rules.
        warnings.append(f"correlation failed: {type(error).__name__}")
        return ()


def _check_terraform_parses(source: SourceFile, warnings: list[str]) -> None:
    """Warn once if a `.tf` file won't parse. The rules reuse the cached result."""
    if not source.rel_path.endswith(".tf"):
        return
    _, error = parse_terraform(source.text)
    if error is not None:
        warnings.append(f"could not parse {source.rel_path}: {error}")


def _run_rule(
    rule: Rule,
    source: SourceFile,
    config: Config,
    findings: list[Finding],
    warnings: list[str],
) -> None:
    """Add one rule's findings for one file, or a warning if the rule raises."""
    try:
        if rule_applies(rule, source):
            # One at a time, so findings yielded before a failure are kept.
            for finding in rule.check(source, config):
                findings.append(finding)
    except Exception as error:
        # Only the type: an exception message can quote the file, secrets included.
        warnings.append(f"rule {rule.id} failed on {source.rel_path}: {type(error).__name__}")
