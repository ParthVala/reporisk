# RepoRisk

A Python CLI that scans a repository's working tree for hardcoded secrets and risky AWS Terraform.

**Status:** in development. `reporisk scan` runs, but there are no detection rules yet, so it
reports no findings; see `PLAN.md`.

## Usage

`reporisk scan PATH` exits 0 if no finding is HIGH or above, 1 if one is, and 2 on an error.

## Development

Requires Python 3.11 or later.

```sh
python3 -m venv .venv && source .venv/bin/activate && pip install -e '.[dev]'
pytest
ruff check .
```
