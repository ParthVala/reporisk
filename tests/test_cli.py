import json
import os
import re
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from reporisk import __version__
from reporisk.cli import main
from reporisk.models import Severity, make_finding

CORRELATION_FIXTURES = Path(__file__).parent / "fixtures" / "correlation"
SECRET_FIXTURES = Path(__file__).parent / "fixtures" / "secrets"


def test_version_option():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert result.output == f"reporisk, version {__version__}\n"


def test_python_dash_m():
    result = subprocess.run(
        [sys.executable, "-m", "reporisk", "--version"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert result.stdout == f"reporisk, version {__version__}\n"


@pytest.fixture
def use_rules(monkeypatch):
    def use(*rules):
        monkeypatch.setattr("reporisk.rules.registry.RULES", rules)

    return use


def run_scan(path, *options):
    return CliRunner().invoke(main, ["scan", str(path), *options])


def explode(*args):
    raise RuntimeError("made-up-secret-value")


def test_clean_repo_exits_0(tmp_path, use_rules, fake_rule):
    use_rules(fake_rule)
    (tmp_path / "a.txt").write_text("nothing here\n")

    result = run_scan(tmp_path)

    assert result.exit_code == 0
    assert result.stdout == "No findings. 1 file scanned.\n"
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("severity", "expected"),
    [(Severity.MEDIUM, 0), (Severity.HIGH, 1), (Severity.CRITICAL, 1)],
)
def test_exit_code_follows_severity(tmp_path, use_rules, fake_rule, severity, expected):
    def check(source, config):
        for found in fake_rule.check(source, config):
            yield make_finding(
                rule_id=found.rule_id,
                title=found.title,
                severity=severity,
                location=found.location,
                message=found.message,
            )

    use_rules(replace(fake_rule, check=check))
    (tmp_path / "a.txt").write_text("FAKE_MARKER\n")

    result = run_scan(tmp_path)

    assert result.exit_code == expected
    assert "a.txt:1  TEST001  Fake rule" in result.stdout


def test_failed_rule_exits_2(tmp_path, use_rules, fake_rule):
    use_rules(replace(fake_rule, check=explode))
    (tmp_path / "a.txt").write_text("text\n")

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert "rule TEST001 failed on a.txt: RuntimeError" in result.stdout


def test_failed_rule_exits_2_and_still_reports_findings(tmp_path, use_rules, fake_rule):
    use_rules(fake_rule, replace(fake_rule, id="BROKEN", check=explode))
    (tmp_path / "a.txt").write_text("FAKE_MARKER\n")

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert "a.txt:1  TEST001" in result.stdout
    assert "rule BROKEN failed on a.txt" in result.stdout


@pytest.mark.parametrize("rel_path", ["locked.txt", "locked"])
def test_unreadable_path_exits_2_and_still_reports_findings(
    tmp_path, use_rules, fake_rule, make_unreadable, rel_path
):
    use_rules(fake_rule)
    (tmp_path / "a.txt").write_text("FAKE_MARKER\n")
    (tmp_path / "locked").mkdir()
    (tmp_path / "locked.txt").write_text("text\n")
    make_unreadable(tmp_path / rel_path)

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert "a.txt:1  TEST001" in result.stdout
    assert f"could not read {rel_path}\n" in result.stdout


def test_repo_config_is_applied(tmp_path, use_rules, fake_rule):
    use_rules(fake_rule)
    (tmp_path / ".reporisk.toml").write_text('[tool.reporisk]\nexclude = ["a.txt"]\n')
    (tmp_path / "a.txt").write_text("FAKE_MARKER\n")

    result = run_scan(tmp_path)

    assert result.exit_code == 0
    assert "No findings." in result.stdout


def test_invalid_config_exits_2(tmp_path):
    (tmp_path / ".reporisk.toml").write_text("[tool.reporisk]\nnope = 1\n")

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == (
        "reporisk: error: invalid config: .reporisk.toml: "
        "unknown key in [tool.reporisk] (allowed: exclude, max_file_size)\n"
    )


def test_missing_path_exits_2(tmp_path):
    result = run_scan(tmp_path / "nope")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "does not exist" in result.stderr


def test_file_instead_of_directory_exits_2(tmp_path):
    (tmp_path / "a.txt").write_text("text\n")

    result = run_scan(tmp_path / "a.txt")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "is a file" in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_unreadable_root_exits_2(tmp_path):
    root = tmp_path / "locked"
    root.mkdir()
    root.chmod(0)
    try:
        result = run_scan(root)
    finally:
        root.chmod(0o700)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.startswith("reporisk: error: ")
    assert "Permission denied" in result.stderr


def test_unexpected_error_exits_2_without_its_message(tmp_path, monkeypatch):
    monkeypatch.setattr("reporisk.cli.render", explode, raising=False)

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert result.stderr == "reporisk: error: unexpected RuntimeError\n"


def test_error_messages_are_escaped(tmp_path, monkeypatch):
    def fail(root):
        raise ValueError("a\x1bb")

    monkeypatch.setattr("reporisk.cli.load_config", fail)

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert "a\\x1bb" in result.stderr
    assert "\x1b" not in result.stderr


def test_leaked_key_with_wildcard_iam_is_reported():
    result = run_scan(CORRELATION_FIXTURES / "positive")

    assert result.exit_code == 1
    assert "Correlated risks (1)" in result.stdout
    assert "RRC001" in result.stdout
    assert result.stderr == ""


def test_json_report_of_correlation_fixture():
    result = run_scan(CORRELATION_FIXTURES / "positive", "--format", "json")

    assert result.exit_code == 1
    assert result.stderr == ""
    report = json.loads(result.stdout)
    assert [f["rule_id"] for f in report["findings"]] == ["RR001", "RR006"]
    assert [f["rule_id"] for f in report["correlated_findings"]] == ["RRC001"]


def test_text_is_the_default_format():
    default = run_scan(CORRELATION_FIXTURES / "positive")
    text = run_scan(CORRELATION_FIXTURES / "positive", "--format", "text")

    assert text.exit_code == default.exit_code == 1
    assert text.stdout == default.stdout
    assert text.stdout.startswith("Correlated risks (1)\n")


def test_json_clean_repo_exits_0(tmp_path, use_rules, fake_rule):
    use_rules(fake_rule)
    (tmp_path / "a.txt").write_text("nothing here\n")

    result = run_scan(tmp_path, "--format", "json")

    assert result.exit_code == 0
    assert json.loads(result.stdout)["findings"] == []


def test_json_with_warnings_exits_2_and_is_complete(tmp_path, use_rules, fake_rule):
    use_rules(fake_rule, replace(fake_rule, id="BROKEN", check=explode))
    (tmp_path / "a.txt").write_text("FAKE_MARKER\n")

    result = run_scan(tmp_path, "--format", "json")

    assert result.exit_code == 2
    report = json.loads(result.stdout)
    assert [f["rule_id"] for f in report["findings"]] == ["TEST001"]
    assert report["warnings"] == ["rule BROKEN failed on a.txt: RuntimeError"]


def test_json_invalid_config_prints_nothing_to_stdout(tmp_path):
    (tmp_path / ".reporisk.toml").write_text("[tool.reporisk]\nnope = 1\n")

    result = run_scan(tmp_path, "--format", "json")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "invalid config" in result.stderr


def test_json_reporter_crash_exits_2_without_its_message(tmp_path, monkeypatch):
    monkeypatch.setattr("reporisk.cli.render_json", explode, raising=False)

    result = run_scan(tmp_path, "--format", "json")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == "reporisk: error: unexpected RuntimeError\n"


def test_unknown_format_exits_2(tmp_path):
    result = run_scan(tmp_path, "--format", "sarif")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "'sarif' is not one of" in result.stderr


@pytest.mark.parametrize("root", [SECRET_FIXTURES, CORRELATION_FIXTURES / "positive"])
def test_json_never_shows_a_raw_secret(root):
    text = "".join(path.read_text() for path in sorted(root.iterdir()) if path.is_file())
    raw = set(re.findall(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b", text))
    # Secret access keys and private-key bodies in the fixtures.
    raw |= set(re.findall(r"wJalr\w+/\w+/\w+|MadeUpFake(?:BareSecret/\d+|Body\w+)", text))
    assert raw

    result = run_scan(root, "--format", "json")

    assert "AKIA****MPLE" in result.stdout
    assert [value for value in raw if value in result.stdout] == []


def test_config_error_on_stderr_does_not_quote_the_file(tmp_path):
    secret = "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"
    (tmp_path / ".reporisk.toml").write_text(f'["{secret}"]\n["{secret}"]\n')

    result = run_scan(tmp_path)

    assert result.exit_code == 2
    assert ".reporisk.toml" in result.stderr
    assert secret not in result.stderr + result.stdout
