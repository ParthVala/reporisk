from io import StringIO

from rich.console import Console

from reporisk.models import Location, ScanResult, Severity, make_finding, make_scan_result
from reporisk.reporters.text import render


def finding(severity=Severity.HIGH, path="app.py", line=1, **fields):
    values = {"rule_id": "TEST001", "title": "Fake rule", "message": "found it"} | fields
    return make_finding(severity=severity, location=Location(path, line), **values)


def output(result, width=80):
    buffer = StringIO()
    console = Console(file=buffer, width=width, color_system=None, force_terminal=False)
    render(result, console)
    return buffer.getvalue()


def test_full_report():
    result = make_scan_result(
        findings=[
            finding(Severity.MEDIUM, "infra/main.tf", 12, rule_id="TEST002", title="Open bucket"),
            finding(Severity.CRITICAL, "app.py", 3, snippet="key = AKIA****WXYZ"),
        ],
        files_scanned=3,
        skipped=[("blob.bin", "binary")],
        warnings=["rule TEST003 failed on app.py: ValueError"],
    )

    assert output(result) == (
        "CRITICAL (1)\n"
        "\n"
        "  app.py:3  TEST001  Fake rule\n"
        "    found it\n"
        "    | key = AKIA****WXYZ\n"
        "\n"
        "MEDIUM (1)\n"
        "\n"
        "  infra/main.tf:12  TEST002  Open bucket\n"
        "    found it\n"
        "\n"
        "Warnings (1)\n"
        "  rule TEST003 failed on app.py: ValueError\n"
        "\n"
        "Skipped files (1)\n"
        "  blob.bin: binary\n"
        "\n"
        "2 findings (1 critical, 1 medium). 3 files scanned.\n"
    )


def test_groups_are_ordered_highest_first():
    # Built directly in the wrong order, so the reporter can't rely on sorting.
    findings = tuple(finding(severity) for severity in Severity)

    text = output(ScanResult(findings=findings))

    headings = [line for line in text.splitlines() if line.endswith("(1)")]
    assert headings == ["CRITICAL (1)", "HIGH (1)", "MEDIUM (1)", "LOW (1)"]


def test_multi_line_snippet_is_indented():
    result = make_scan_result(findings=[finding(snippet="first\r\n\tsecond\n")])

    assert "    | first\n    |     second\n\n" in output(result)


def test_rich_markup_is_printed_literally():
    text = "[bold]x[/bold] :smile: # reporisk:ignore[RR001] [/]"
    result = make_scan_result(
        findings=[finding(path="[red].py", title=text, message=text, snippet=text)],
        skipped=[("[blue].bin", "binary")],
        warnings=[text],
    )

    printed = output(result)

    assert printed.count(text) == 4
    assert "[red].py:1" in printed
    assert "[blue].bin: binary" in printed


def test_control_characters_are_escaped():
    result = make_scan_result(
        findings=[finding(path="a\nb.py", message="x\x1b[2Jy", snippet="p\x1b]0;q\x07\rr")],
        skipped=[("c\x1b.bin", "binary")],
        warnings=["rule TEST001 failed on d‮.py: ValueError"],
    )

    printed = output(result)

    assert "a\\nb.py:1" in printed
    assert "x\\x1b[2Jy" in printed
    assert "p\\x1b]0;q\\x07\\rr" in printed
    assert "c\\x1b.bin" in printed
    assert "d\\u202e.py" in printed
    assert all(char.isprintable() or char == "\n" for char in printed)


def test_long_lines_are_not_wrapped():
    path = "very/deeply/nested/directory/" * 3 + "main.tf"
    result = make_scan_result(findings=[finding(path=path, line=42)])

    assert f"{path}:42" in output(result, width=40)


def test_empty_sections_are_left_out():
    text = output(make_scan_result(findings=[finding()], files_scanned=1))

    assert "app.py:1" in text
    assert "Warnings" not in text
    assert "Skipped" not in text
    assert "|" not in text


def test_summary_counts_by_severity():
    findings = [finding(Severity.HIGH), finding(Severity.HIGH), finding(Severity.LOW)]

    text = output(make_scan_result(findings=findings, files_scanned=2))

    assert text.endswith("\n3 findings (2 high, 1 low). 2 files scanned.\n")


def test_summary_uses_singular():
    text = output(make_scan_result(findings=[finding()], files_scanned=1))

    assert text.endswith("\n1 finding (1 high). 1 file scanned.\n")


def test_no_findings():
    assert output(make_scan_result(files_scanned=4)) == "No findings. 4 files scanned.\n"


def test_no_findings_still_shows_warnings_and_skipped():
    result = make_scan_result(skipped=[("x.bin", "binary")], warnings=["something failed"])

    assert output(result) == (
        "Warnings (1)\n"
        "  something failed\n"
        "\n"
        "Skipped files (1)\n"
        "  x.bin: binary\n"
        "\n"
        "No findings. 0 files scanned.\n"
    )
