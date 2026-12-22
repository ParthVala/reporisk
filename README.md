# RepoRisk

RepoRisk is a Python CLI that scans a repository's working tree (not its git history) for
hardcoded secrets and risky AWS Terraform, and reports the findings as text or JSON. It works
offline. It is a learning project, built to practise Claude Code.

## Install

Requires Python 3.11 or later. From a clone of this repository:

```sh
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
```

## Usage

```sh
reporisk scan PATH                              # text report (the default)
reporisk scan PATH --format json > report.json  # JSON report
```

`PATH` is a directory.

| Exit code | Meaning |
|---|---|
| 0 | No finding at HIGH or above, and no warnings |
| 1 | At least one finding at HIGH or above, and no warnings |
| 2 | A usage or runtime error, or a warning (the results may be incomplete) |

A warning means a file or directory couldn't be read, a `.tf` file couldn't be parsed, or a
rule or correlation failed.

The scan leaves out symlinks and the `.git`, `.venv`, `venv`, `node_modules` and `__pycache__`
directories. Binary files and files over 1 MiB are listed as skipped, which doesn't change the
exit code.

Optional settings go in `.reporisk.toml`, or in `pyproject.toml` if there is no
`.reporisk.toml`, at the root of the scanned directory:

```toml
[tool.reporisk]
exclude = ["vendor/*"]     # globs matched against relative paths
max_file_size = 2097152    # bytes; the default is 1048576
```

## Rules

| ID | Severity | Reports |
|---|---|---|
| RR001 | CRITICAL | An AWS access key ID (`AKIA...` or `ASIA...`) in a text file |
| RR002 | CRITICAL | A private key header (RSA, EC, DSA, OpenSSH, PKCS#8 or PGP) in a text file |
| RR005 | HIGH | A security group ingress open to `0.0.0.0/0` or `::/0` on port 22, 3389 or all ports |
| RR006 | HIGH | An IAM policy statement that allows action `*` on resource `*` |
| RRC001 | CRITICAL | The same scan has both an RR001 and an RR006 finding (risk score 10) |

RR005 and RR006 read `.tf` files and check literal values only. RR001 values are redacted in
snippets and messages. RR002 shows only the key's header line.

## JSON example

A scan of a directory holding one file, `keys.env`, with AWS's documented example key ID:

```json
{
  "reporisk_version": "0.1.0",
  "findings": [
    {
      "rule_id": "RR001",
      "title": "AWS access key ID",
      "severity": "critical",
      "risk_score": 9,
      "location": { "path": "keys.env", "line": 1, "column": 19 },
      "message": "AWS access key ID committed (AKIA****MPLE).",
      "snippet": "AKIA****MPLE"
    }
  ],
  "correlated_findings": [],
  "warnings": [],
  "skipped": [],
  "summary": {
    "files_scanned": 1,
    "findings": 1,
    "by_severity": { "critical": 1, "high": 0, "medium": 0, "low": 0 },
    "correlated_findings": 0,
    "warnings": 0,
    "skipped": 0
  }
}
```

(Some objects are condensed onto one line here.)

## How this was built with Claude Code

- **`CLAUDE.md` and `PLAN.md`:** `CLAUDE.md` holds the invariants and workflow Claude follows,
  such as never printing a raw secret. `PLAN.md` holds the design, the milestones and the
  plans for them. Its "Scope cut" section defines v1.
- **Test-first:** tests and fake fixtures are written first, then the code, then `pytest` and
  `ruff check .` are run. Each diff is reviewed by hand.
- **`add-rule` skill** (`.claude/skills/add-rule/`): the steps for adding a detection rule,
  from reading the spec through fixtures, failing tests, the rule and its registry entry.
- **Ruff hook** (`.claude/hooks/ruff-edit.sh`): after Claude edits or writes a Python file,
  the hook formats and lints it and sends lint errors back to Claude.
- **`security-reviewer` subagent** (`.claude/agents/`): an independent review that tries to
  make the tool leak secrets, hang or crash. See [review 1](docs/security-review-1.md) and
  [review 2](docs/security-review-2.md).

## Known limits

Do not treat a clean result as proof that a repository is safe.

**Not built**

- Rules RR003 (generic secrets), RR004 (public S3 buckets), RR007 (unencrypted storage) and
  RR008 (public RDS).
- The allowlist, SARIF output and `--fail-on` (the threshold is fixed at HIGH).

**Missed detections**

- Service wildcards such as `iam:*` and `s3:*` are not reported.
- Terraform variables are never resolved, even when they have a default.
- A key ID directly next to `_`, a letter or a digit is not detected.
- A `.tf` file starting with a UTF-8 BOM is not parsed (warning, exit 2).
- A number over 4300 digits makes its whole `.tf` file fail to parse (warning, exit 2).
- A very deeply nested literal policy with a wildcard can produce no finding and no warning.
- A zero-padded port string longer than 20 characters is ignored without a warning.

**Output and trust**

- Secrets in file and directory names are printed as they are.
- Short secrets used as Terraform block names can still be printed, as can some other shapes,
  such as UUID-style tokens.
- Some ordinary long block names are masked as `****`.
- Block names have no length cap, so a huge name can greatly inflate the output.
- The scanned repository's own config is trusted. It can exclude files, for example with
  `exclude = ["*"]`, so a hostile pull request can hide a key and still exit 0.
