# RepoRisk

A Python CLI that scans a repository's working tree for hardcoded secrets and risky AWS Terraform.

**Status:** in development. Only `reporisk --version` works so far; see `PLAN.md`.

## Development

Requires Python 3.11 or later.

```sh
python3 -m venv .venv && source .venv/bin/activate && pip install -e '.[dev]'
pytest
ruff check .
```
