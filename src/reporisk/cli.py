"""Command-line interface."""

import click

from reporisk import __version__


@click.group()
@click.version_option(__version__, prog_name="reporisk")
def main() -> None:
    """Scan a repository for hardcoded secrets and risky AWS Terraform."""
