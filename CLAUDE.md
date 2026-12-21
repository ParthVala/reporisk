# CLAUDE.md

RepoRisk is a Python CLI that scans a repository's **working tree** (not git
history) for hardcoded secrets and risky AWS Terraform, and reports findings
as text, JSON, or SARIF. It's a learning project, built to practise Claude
Code. The full design and milestones (M0–M8) are in `PLAN.md`.

## Status
M1 (core engine) done. M2 done for v1 scope (RR001 key ID only, RR002; RR003 and
the allowlist are Later). M3 (Terraform parsing) done, including step 5 (`${...}`
with quotes or brackets inside a JSON policy). M4 done for v1 scope (RR005, RR006).
Gap: RR006 reports only Action `*`; service wildcards (`iam:*` HIGH, `s3:*` MEDIUM)
are not reported in v1. M5 (RRC001) in progress: commits 1 and 2 done (`correlate.py`,
`ScanResult.correlated`, engine wiring). Correlated findings are not printed yet.
Next: M5 commit 3 (text report section and summary), then commit 4 (CLI test).
v1 scope was cut: see "Scope cut" at the end of `PLAN.md`, which wins over earlier
sections and over this file. Update this line as milestones finish.

## Commands (once scaffolded in M0)
- Setup: `python3 -m venv .venv && source .venv/bin/activate && pip install -e '.[dev]'`
- Test: `pytest` (single: `pytest tests/test_rules_terraform.py -k rr006`)
- Lint: `ruff check .`
- Format: `ruff format .`
- Run: `reporisk scan PATH --format text|json|sarif [--output FILE] [--fail-on SEVERITY] [--exclude GLOB] [--rules RR001,RR006] [--no-allowlist]`
- Exit codes: 0 no findings at or above `--fail-on` (default high), 1 findings, 2 error.

## Architecture (src layout, `src/reporisk/`)
Pipeline: `cli.py` → `config.py` → `walker.py` → `engine.py` → `correlate.py`
(runs over all findings after the rules) → `reporters/{text,json,sarif}.py`.
- Each rule is a frozen `Rule` record (`rules/base.py`) holding metadata, a `check`
  function and an optional `applies_to` function. `rules/registry.py` is an
  explicit list of those records.
- Secret rules RR001–RR003: `rules/secrets.py`. Terraform rules RR004–RR008:
  `rules/terraform_aws.py`, using `parsers/terraform.py` (python-hcl2 wrapper).
  A parse error is a warning, never a crash.
- Correlation RRC001: fires when a scan has both RR001 and RR006. CRITICAL, score 10.
  `--rules` filtering happens before correlation.
- Suppression: inline `# reporisk:ignore[RR00X]` in `suppress.py`.

## Invariants
- Plain, readable Python. Put behaviour in small functions where that's natural
  (walker, engine, reporters, exit-code logic).
- Classes are allowed where PLAN.md uses them: frozen dataclasses and Enums for
  data (Severity, Location, Finding, Config, ScanResult), and the `Rule` record in
  `rules/base.py`. Rules are registered in `rules/registry.py` as PLAN.md describes.
- Config errors raise `ValueError` (as implemented in config.py). Don't add custom
  exception classes unless I ask.
- Don't introduce new classes beyond those in PLAN.md without asking me first.
- Never output a raw secret. Redact matched values (like `AKIA****WXYZ`) in
  every reporter. A test asserts this.
- RR001 pattern: `\b(AKIA|ASIA)[A-Z2-7]{16}\b`. The allowlist is opt-in.
- RR006: HIGH for `*` or `iam|sts|kms|organizations|secretsmanager:*`, MEDIUM for
  other `<svc>:*`. Both need Resource `"*"`. One finding per statement.
- Terraform rules check literal values only. Interpolations like `${var.x}`
  are unknown and must not raise a finding.
- Use `python-hcl2` for Terraform. No regex for HCL.
- Work offline. No network calls in code or tests. The SARIF schema is vendored at
  `tests/schemas/sarif-schema-2.1.0.json`.
- Fixtures: fake values only (AWS's documented example keys or made-up ones),
  only under `tests/fixtures/{secrets,terraform,correlation}/`, each with a
  "FAKE" comment. Every rule needs a positive and a negative fixture.

## Workflow
- Plan first for anything touching more than one file.
- One milestone per branch, small commits, and I review every diff.
- Run `pytest` and `ruff check .` before saying a task is done.
- Don't edit `PLAN.md` unless asked.