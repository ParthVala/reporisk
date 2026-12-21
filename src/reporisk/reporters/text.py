"""Human-readable report."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from reporisk.correlate import remediation_for
from reporisk.models import Finding, ScanResult, Severity


def render(result: ScanResult, console: Console) -> None:
    """Print correlated risks, findings by severity, warnings, skipped files and a summary.

    Snippets are printed as the finding holds them: rules redact them.
    """
    _print_correlated(console, result.correlated)
    for severity in sorted(Severity, reverse=True):
        group = [f for f in result.findings if f.severity == severity]
        if group:
            _print(console, f"{severity.name} ({len(group)})", style="bold")
            for finding in group:
                _print(console)
                _print_finding(console, finding)
            _print(console)

    _print_section(console, "Warnings", [escape_unprintable(w) for w in result.warnings])
    _print_section(
        console,
        "Skipped files",
        [
            f"{escape_unprintable(path)}: {escape_unprintable(reason)}"
            for path, reason in result.skipped
        ],
    )
    _print(console, _summary(result))


def _print_correlated(console: Console, correlated: tuple[Finding, ...]) -> None:
    if not correlated:
        return
    _print(console, f"Correlated risks ({len(correlated)})", style="bold red")
    for finding in correlated:
        _print(console)
        _print_correlated_finding(console, finding)
    _print(console)


def _print_correlated_finding(console: Console, finding: Finding) -> None:
    _print(console, f"  {_heading(finding)}  (risk {finding.risk_score})")
    _print(console, f"    {escape_unprintable(finding.message)}")
    _print(console, "    Related:")
    for related in finding.related:
        _print(console, f"      {escape_unprintable(related.rule_id)}  {_where(related)}")
    steps = remediation_for(finding.rule_id)
    if steps:
        _print(console, "    What to do:")
        for number, step in enumerate(steps, start=1):
            _print(console, f"      {number}. {step}")


def _where(finding: Finding) -> str:
    return f"{escape_unprintable(finding.location.path)}:{finding.location.line}"


def _heading(finding: Finding) -> str:
    rule_id = escape_unprintable(finding.rule_id)
    return f"{_where(finding)}  {rule_id}  {escape_unprintable(finding.title)}"


def _print_finding(console: Console, finding: Finding) -> None:
    _print(console, f"  {_heading(finding)}")
    _print(console, f"    {escape_unprintable(finding.message)}")
    if finding.snippet is not None:
        for line in finding.snippet.removesuffix("\n").split("\n"):
            line = line.removesuffix("\r")  # CRLF line endings
            _print(console, f"    | {escape_unprintable(line)}")


def _print_section(console: Console, title: str, lines: list[str]) -> None:
    if not lines:
        return
    _print(console, f"{title} ({len(lines)})", style="bold")
    for line in lines:
        _print(console, f"  {line}")
    _print(console)


def _summary(result: ScanResult) -> str:
    files = f"{_count(result.files_scanned, 'file')} scanned."
    correlated = ""
    if result.correlated:
        correlated = f", {_count(len(result.correlated), 'correlated risk')}"
    if not result.findings:
        return f"No findings{correlated}. {files}"

    counts = []
    for severity in sorted(Severity, reverse=True):
        number = sum(f.severity == severity for f in result.findings)
        if number:
            counts.append(f"{number} {severity.name.lower()}")
    total = _count(len(result.findings), "finding")
    return f"{total} ({', '.join(counts)}){correlated}. {files}"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def escape_unprintable(text: str) -> str:
    """Escape unprintable characters.

    The text comes from the scanned repository, which could otherwise send
    terminal control codes or fake report lines.
    """
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text.expandtabs(4)
    )


def _print(console: Console, line: str = "", style: str = "") -> None:
    # Text() keeps "[...]" from being read as markup. soft_wrap keeps path:line whole.
    console.print(Text(line, style=style), soft_wrap=True)
