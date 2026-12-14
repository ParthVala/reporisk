# RepoRisk v1 — Plan

## Context
The repo `/Users/parthvala/Desktop/Security/P/reporisk` is empty: one initial commit and an untracked `test.txt` ("Testing"). The goal is RepoRisk, a Python CLI that scans a repository's working tree for hardcoded secrets and risky AWS Terraform, and reports findings as text, JSON, or SARIF. There's no existing code to reuse, so this plan sets up everything from scratch.

Decisions confirmed with the user:
- Terraform is parsed with **python-hcl2**.
- Output formats: **text, JSON, SARIF**.
- Scope: **working tree only** (git history waits for v2).
- Packaging: **pyproject.toml + pip/venv** (hatchling backend). Python ≥3.11; the local machine has 3.15.

## Project structure
```
reporisk/
├── pyproject.toml            # hatchling; deps: python-hcl2, click (CLI), rich (text output); dev: pytest, jsonschema
├── README.md
├── .gitignore
├── src/reporisk/
│   ├── __init__.py           # __version__
│   ├── __main__.py           # python -m reporisk
│   ├── cli.py                # `reporisk scan PATH [--format text|json|sarif] [--output FILE]
│   │                         #   [--fail-on SEVERITY] [--exclude GLOB] [--rules ID,..]`
│   ├── models.py             # Finding, Severity (LOW/MEDIUM/HIGH/CRITICAL), Location, risk_score,
│   │                         #   related: list[Finding] (used by correlated findings)
│   ├── config.py             # loads [tool.reporisk] from pyproject.toml or .reporisk.toml (tomllib)
│   ├── correlate.py          # cross-finding correlation pass (RRC001)
│   ├── walker.py             # file discovery: honors .gitignore-ish excludes, skips binaries/large files, .git/
│   ├── engine.py             # loads rules, dispatches files by type, collects findings
│   ├── rules/
│   │   ├── base.py           # frozen Rule record: id, title, severity, description, remediation, check, optional applies_to
│   │   ├── registry.py       # explicit list of Rule records
│   │   ├── secrets.py        # RR001–RR003
│   │   └── terraform_aws.py  # RR004–RR008
│   ├── parsers/
│   │   └── terraform.py      # python-hcl2 wrapper -> normalized resource list + best-effort line numbers
│   ├── suppress.py           # inline `# reporisk:ignore[RR00X]` handling
│   └── reporters/
│       ├── text.py
│       ├── json.py
│       └── sarif.py          # SARIF 2.1.0
└── tests/
    ├── fixtures/{secrets,terraform,correlation}/   # positive and negative samples for each rule
    ├── schemas/sarif-schema-2.1.0.json  # vendored OASIS schema (committed; tests never hit the network)
    ├── test_correlate.py
    ├── test_rules_secrets.py
    ├── test_rules_terraform.py
    ├── test_reporters.py
    └── test_cli.py
```
Exit codes: `0` no findings at or above `--fail-on` (default `high`), `1` findings found, `2` usage or runtime error.

## The 8 v1 rules
| ID | Name | Target | Severity | Detection |
|----|------|--------|----------|-----------|
| RR001 | AWS access key ID | any text file | CRITICAL | `\b(AKIA\|ASIA)[A-Z2-7]{16}\b` (base32 key body), plus `aws_secret_access_key` nearby → also reports the secret. Matches listed in the configured allowlist are skipped |
| RR002 | Private key material | any text file | CRITICAL | `-----BEGIN (RSA\|EC\|OPENSSH\|DSA\|PGP )?PRIVATE KEY-----` |
| RR003 | Generic hardcoded secret | any text file | HIGH | assignment to `password\|secret\|token\|api_key...` with a high-entropy literal (Shannon ≥ 3.5, length ≥ 16); excludes placeholders such as `changeme`, `${var}`, `<...>` |
| RR004 | Public S3 bucket | `.tf` | HIGH | `aws_s3_bucket_acl`/`aws_s3_bucket` acl `public-read*`, or `aws_s3_bucket_public_access_block` with any `block_*`/`ignore_*` = false |
| RR005 | Security group open to the world | `.tf` | HIGH | `aws_security_group(_rule)` / `aws_vpc_security_group_ingress_rule` ingress `0.0.0.0/0` or `::/0` on port 22, 3389, or all ports |
| RR006 | IAM wildcard policy | `.tf` | HIGH / MEDIUM | inline/`aws_iam_policy` JSON or `aws_iam_policy_document` with `Effect=Allow` and `Resource="*"`, plus either a full wildcard `Action="*"` (**HIGH**) or a service-level wildcard `<svc>:*`. Service wildcards are **HIGH** for privilege-sensitive services (`iam`, `sts`, `kms`, `organizations`, `secretsmanager`) and **MEDIUM** for any other service (for example `s3:*`, `ec2:*`). Actions may be a string or a list. One finding per statement lists every wildcard action it matched |
| RR007 | Unencrypted storage | `.tf` | MEDIUM | `aws_ebs_volume`/`aws_db_instance`/`aws_rds_cluster` with `encrypted`/`storage_encrypted` missing or false |
| RR008 | Publicly accessible RDS | `.tf` | HIGH | `aws_db_instance`/`aws_rds_cluster_instance` with `publicly_accessible = true` |

Notes:
- Secret findings **redact** the matched value in every output (for example `AKIA****WXYZ`), so the report never leaks the secret.
- Terraform rules check literal values only. A `${var.x}` value is treated as unknown, so it raises no finding.
- **Allowlist (RR001):** opt-in, so nothing is skipped by default. It's configured in `pyproject.toml` / `.reporisk.toml`:
  ```toml
  [tool.reporisk.allowlist]
  aws_access_key_ids = ["AKIAIOSFODNN7EXAMPLE"]   # AWS's documented example key
  ```
  A `--no-allowlist` flag turns it off for audits. Allowlisted matches are counted in the summary ("1 allowlisted") but not reported as findings.

## Correlated finding: RRC001
- **Trigger:** one scan produces at least one RR001 finding and at least one RR006 finding (either severity tier).
- **Output:** a single `RRC001 "Leaked AWS key + over-permissive IAM policy"` finding, severity CRITICAL, with a `risk_score` above either input finding's. Scoring: base scores LOW=1, MEDIUM=4, HIGH=7, CRITICAL=9; correlated = `min(10, max(inputs) + 1)`, so it's always 10 when RR001 is involved. `related` lists every contributing finding's rule ID and location.
- **Explanation** (plain English): "An AWS access key is committed in `<file>:<line>`, and this repo defines an IAM policy granting `<actions>` on all resources (`<file>:<line>`). If the key belongs to an identity with this policy, anyone with repo access may control those AWS resources."
- **Remediation checklist:** 1) Deactivate and delete the key in IAM, then rotate any dependants. 2) Review CloudTrail for activity by that key ID since it was first committed. 3) Scope the policy to specific actions and resource ARNs. 4) Purge the key from git history (for example with git filter-repo) and keep secrets in a secrets manager.
- **Behaviour:** the original RR001 and RR006 findings are still reported. The correlation runs after all rules, in `engine.py` → `correlate.py`, and `--rules` filtering applies to RR001/RR006 first. It's built as a small list of correlation definitions so more pairs can be added in v2.
- **Reporters:**
  - **text:** a highlighted "Correlated risks" section at the top, with the explanation and a numbered checklist.
  - **JSON:** a top-level `correlated_findings` array (`id`, `severity`, `risk_score`, `explanation`, `remediation[]`, `related[]`).
  - **SARIF:** a result whose `ruleId` is RRC001, with the rule defined in `tool.driver.rules` (`help.markdown` holds the checklist). `locations` holds the key's location and `relatedLocations` holds the policy's. `properties.risk_score` is set and `security-severity` is `"10.0"`.
- **Risk score everywhere:** every finding carries `risk_score` (base table above), shown in JSON and in SARIF `properties`.

## Milestones
1. **M0: Scaffold.** pyproject, package layout, `reporisk --version`, pytest setup, `.gitignore`, README stub. Remove `test.txt`, with the user's okay.
2. **M1: Core engine.** models (including `risk_score` and `related`), config loader, file walker (exclusions, binary and size skipping), Rule record and registry, engine, text reporter, exit codes.
3. **M2: Secret rules.** RR001–RR003 with redaction, entropy helper, the RR001 allowlist plus `--no-allowlist`, fixtures and tests (the example key is flagged without the allowlist and skipped with it).
4. **M3: Terraform parsing.** hcl2 wrapper, resource normalization, line-number mapping, graceful handling of parse errors (reported as a warning, not a crash).
5. **M4: Terraform rules.** RR004–RR008 with fixtures and tests, including RR006 tiers: `*` → HIGH, `iam:*` → HIGH, `s3:*` → MEDIUM, `s3:GetObject` → no finding, and `s3:*` on a specific ARN → no finding.
6. **M5: Correlation.** `correlate.py`, RRC001 scoring, explanation and checklist, text-reporter section. Tests: key + policy → RRC001; key only or policy only → none; correlation is suppressed when `--rules` excludes RR001.
7. **M6: Reporters.** JSON (`correlated_findings`) and SARIF 2.1.0 (RRC001 rule, `relatedLocations`, `risk_score`), plus `--output`. Vendor `tests/schemas/sarif-schema-2.1.0.json` and validate against it offline.
8. **M7: Usability.** inline suppressions, `--rules`, `--exclude`, `--fail-on`, README with rule docs, the allowlist config and examples.
9. **M8: Release prep.** run against a sample repo (for example a deliberately vulnerable Terraform example), fix false positives, tag v0.1.0.

## Verification
- `python -m venv .venv && pip install -e '.[dev]' && pytest`: every rule has at least one positive and one negative fixture.
- `reporisk scan tests/fixtures --format text` lists the expected findings, and the exit code is 1.
- `reporisk scan tests/fixtures/clean` exits 0.
- `--format json` output parses with `python -m json.tool`. The SARIF output validates against the **vendored** schema at `tests/schemas/sarif-schema-2.1.0.json` (`jsonschema` dev dependency, no network) and shows no raw secret values (a test asserts this).
- `reporisk scan tests/fixtures/correlation` produces RRC001 in all three formats with `risk_score` 10, and the original RR001 and RR006 findings are still present.
- The RR001 example key appears as a finding with no config, and is skipped once `.reporisk.toml` allowlists it.
