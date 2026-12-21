import os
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


def run_scan(path):
    return CliRunner().invoke(main, ["scan", str(path)])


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
        "reporisk: error: invalid config: .reporisk.toml: unknown key(s) in [tool.reporisk]: nope\n"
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


def test_error_messages_are_escaped(tmp_path):
    (tmp_path / ".reporisk.toml").write_text('[tool.reporisk]\n"a\\u001bb" = 1\n')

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
