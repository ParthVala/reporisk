import subprocess
import sys

from click.testing import CliRunner

from reporisk import __version__
from reporisk.cli import main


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
