import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from reporisk import __version__
from reporisk.config import Config
from reporisk.correlate import RRC001_REMEDIATION
from reporisk.engine import scan
from reporisk.models import Location, ScanResult, Severity, make_finding, make_scan_result
from reporisk.reporters.json import render as render_json
from reporisk.reporters.text import render

CORRELATION_FIXTURES = Path(__file__).parent / "fixtures" / "correlation"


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


def correlated_risk(policy_path="infra/iam.tf"):
    related = (
        finding(path="keys.env", line=2, rule_id="RR001"),
        finding(path=policy_path, line=3, rule_id="RR006"),
    )
    return finding(
        Severity.CRITICAL,
        "keys.env",
        2,
        rule_id="RRC001",
        title="Fake correlation",
        message="both together",
        risk_score=10,
        related=related,
    )


def test_correlated_risks_come_first_with_a_bold_red_heading():
    result = make_scan_result(findings=[finding(Severity.CRITICAL)], correlated=[correlated_risk()])

    text = output(result)

    assert text.startswith("Correlated risks (1)\n")
    assert text.index("Correlated risks (1)") < text.index("CRITICAL (1)")

    buffer = StringIO()
    render(result, Console(file=buffer, color_system="standard", force_terminal=True))
    assert "\x1b[1;31mCorrelated risks (1)\x1b[0m" in buffer.getvalue()


def test_correlated_risk_entry():
    text = output(make_scan_result(correlated=[correlated_risk()]))

    first, second, third, fourth = RRC001_REMEDIATION
    assert text.startswith(
        "Correlated risks (1)\n"
        "\n"
        "  keys.env:2  RRC001  Fake correlation  (risk 10)\n"
        "    both together\n"
        "    Related:\n"
        "      RR001  keys.env:2\n"
        "      RR006  infra/iam.tf:3\n"
        "    What to do:\n"
        f"      1. {first}\n"
        f"      2. {second}\n"
        f"      3. {third}\n"
        f"      4. {fourth}\n"
        "\n"
    )


def test_no_correlated_section_without_correlated_findings():
    text = output(make_scan_result(findings=[finding()], files_scanned=1))

    assert "Correlated" not in text
    assert "correlated" not in text


def test_summary_counts_correlated_risks():
    one = make_scan_result(findings=[finding()], correlated=[correlated_risk()], files_scanned=2)
    two = make_scan_result(
        findings=[finding()], correlated=[correlated_risk(), correlated_risk()], files_scanned=2
    )

    assert output(one).endswith("\n1 finding (1 high), 1 correlated risk. 2 files scanned.\n")
    assert output(two).endswith("\n1 finding (1 high), 2 correlated risks. 2 files scanned.\n")


def test_correlated_report_never_shows_the_raw_key():
    root = CORRELATION_FIXTURES / "positive"
    key = (root / "keys.env").read_text().split("AWS_ACCESS_KEY_ID=")[1].strip()

    text = output(scan(root, Config()))

    assert "Correlated risks (1)" in text
    assert key not in text


def test_unprintable_related_path_is_escaped():
    result = make_scan_result(correlated=[correlated_risk(policy_path="a\x1b[2Jb.tf")])

    text = output(result)

    assert "RR006  a\\x1b[2Jb.tf:3" in text
    assert "\x1b" not in text


def parsed(result):
    return json.loads(render_json(result))


def test_json_of_an_empty_result():
    assert parsed(make_scan_result()) == {
        "reporisk_version": __version__,
        "findings": [],
        "correlated_findings": [],
        "warnings": [],
        "skipped": [],
        "summary": {
            "files_scanned": 0,
            "findings": 0,
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "correlated_findings": 0,
            "warnings": 0,
            "skipped": 0,
        },
    }


def test_json_finding():
    result = make_scan_result(findings=[finding(line=7)])

    assert parsed(result)["findings"] == [
        {
            "rule_id": "TEST001",
            "title": "Fake rule",
            "severity": "high",
            "risk_score": 7,
            "location": {"path": "app.py", "line": 7, "column": None},
            "message": "found it",
            "snippet": None,
        }
    ]


def test_json_severity_counts_and_order():
    findings = [finding(Severity.LOW), finding(Severity.HIGH), finding(Severity.HIGH)]

    report = parsed(make_scan_result(findings=findings, files_scanned=2))

    assert [f["severity"] for f in report["findings"]] == ["high", "high", "low"]
    assert report["summary"]["findings"] == 3
    assert report["summary"]["files_scanned"] == 2
    assert report["summary"]["by_severity"] == {"critical": 0, "high": 2, "medium": 0, "low": 1}


def test_json_correlated_finding():
    report = parsed(make_scan_result(correlated=[correlated_risk()]))

    assert report["correlated_findings"] == [
        {
            "rule_id": "RRC001",
            "title": "Fake correlation",
            "severity": "critical",
            "risk_score": 10,
            "location": {"path": "keys.env", "line": 2, "column": None},
            "explanation": "both together",
            "remediation": list(RRC001_REMEDIATION),
            "related": [
                {
                    "rule_id": "RR001",
                    "location": {"path": "keys.env", "line": 2, "column": None},
                },
                {
                    "rule_id": "RR006",
                    "location": {"path": "infra/iam.tf", "line": 3, "column": None},
                },
            ],
        }
    ]
    assert report["findings"] == []
    assert report["summary"]["correlated_findings"] == 1


def test_json_warnings_and_skipped():
    result = make_scan_result(skipped=[("x.bin", "binary")], warnings=["something failed"])

    report = parsed(result)

    assert report["warnings"] == ["something failed"]
    assert report["skipped"] == [{"path": "x.bin", "reason": "binary"}]
    assert report["summary"]["warnings"] == 1
    assert report["summary"]["skipped"] == 1


def test_json_escapes_unprintable_and_non_ascii_characters():
    text = "a\x1b[2J\x7f\x9b\u202e\u00e9\nb"
    result = make_scan_result(findings=[finding(path=text, message=text, snippet=text)])

    printed = render_json(result)

    assert printed.isascii()
    assert all(char.isprintable() or char == "\n" for char in printed)
    found = json.loads(printed)["findings"][0]
    assert (found["location"]["path"], found["message"], found["snippet"]) == (text, text, text)
