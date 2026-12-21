"""Command-line interface."""

import sys
from pathlib import Path
from typing import NoReturn

import click
from rich.console import Console

from reporisk import __version__
from reporisk.config import load_config
from reporisk.engine import scan
from reporisk.models import ERROR_EXIT_CODE, Severity, exit_code
from reporisk.reporters.json import render as render_json
from reporisk.reporters.text import escape_unprintable, render
from reporisk.rules import registry


@click.group()
@click.version_option(__version__, prog_name="reporisk")
def main() -> None:
    """Scan a repository for hardcoded secrets and risky AWS Terraform."""


@main.command("scan")
# readable=False leaves an unreadable directory to the walker, so it's reported like other errors.
@click.argument(
    "path", type=click.Path(exists=True, file_okay=False, readable=False, path_type=Path)
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    show_default=True,
    help="How to print the report.",
)
def scan_command(path: Path, output_format: str) -> None:
    """Scan the repository at PATH.

    Exits 0 if no finding is HIGH or above, 1 if one is, and 2 on an error,
    including a rule that failed or a file that couldn't be read.
    """
    try:
        try:
            config = load_config(path)
        except ValueError as error:
            _fail(f"invalid config: {error}")
        # registry.RULES is looked up here, not bound at import, so tests can replace it.
        result = scan(path, config, registry.RULES)
        if output_format == "json":
            # Built in full before printing, so stdout never holds half a document.
            click.echo(render_json(result))
        else:
            render(result, Console())
    except OSError as error:
        _fail(str(error))
    except Exception as error:
        # Python would exit 1, which reads as "findings". The message could quote a secret.
        _fail(f"unexpected {type(error).__name__}")
    sys.exit(exit_code(result, Severity.HIGH))


def _fail(message: str) -> NoReturn:
    """Print an error to stderr and exit."""
    click.echo(f"reporisk: error: {escape_unprintable(message)}", err=True)
    sys.exit(ERROR_EXIT_CODE)
