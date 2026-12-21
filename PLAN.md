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

## M2 detail
Approved plan for M2. Where it differs from the sections above, this section wins.

### Decisions
1. Every rule's `check` takes `(source, config)`. This is how the allowlist reaches RR001.
2. `Finding` gains `allowlisted: bool = False` and `ScanResult` gains `allowlisted: int = 0`. No new classes.
3. The RR002 regex is fixed and also matches `ENCRYPTED PRIVATE KEY` (see RR002 below).
4. A nearby AWS secret access key (within ±5 lines) is reported inside the RR001 finding, and RR003 skips that line.
5. An unreadable file or directory is a warning only (not also listed under Skipped), so the scan exits 2.
6. RR003 accepts an unquoted value only when the whole line is `NAME=value` or `NAME: value`.

### Cleanups (first)
- **Default excluded directories:** `.git`, `.venv`, `venv`, `node_modules`, `__pycache__` are pruned at any depth and not listed under Skipped. They live in `walker.py`, not in `Config.exclude`, so a user's `exclude` doesn't replace them. Only directories: a file called `venv` is still scanned.
- **Unreadable paths:** the walker still yields `Skipped(rel_path, "unreadable")` (the reason becomes a named constant). The engine turns it into the warning `could not read <path>`. `exit_code` is unchanged apart from its docstring. Binary and too-large files stay ordinary skips.

### Shared helpers (`rules/secrets.py`)
- `redact(value)`: first 4 + `****` + last 4 for values of 20 or more characters, otherwise `****`.
- `_redact_line(line)`: masks every RR001 key ID, AWS secret access key and RR003 value on the line. Snippets built from a line go through it and are capped at about 200 characters.
- `_numbered_lines(text)`: splits on `"\n"` only, not `splitlines()`. Columns count from 1.

### RR002: private key (CRITICAL)
```
-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----
-----BEGIN PGP PRIVATE KEY BLOCK-----
```
- One finding per header, at the header's line and column. The message names the key type.
- The snippet is the matched header only, because the key body can sit on the same line (for example in a JSON string).

### RR001: AWS access key ID (CRITICAL)
- Pattern `\b(AKIA|ASIA)[A-Z2-7]{16}\b`, one finding per match.
- Nearby secret: `aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+]{40})` (ignoring case) within ±5 lines. No finding of its own: the RR001 message gives its line, and both values are redacted in the snippet. If the key ID is allowlisted, its paired secret is skipped too.
- `[tool.reporisk.allowlist] aws_access_key_ids` becomes `Config.aws_key_allowlist: tuple[str, ...] = ()`. Entries must match the RR001 pattern. A bad value or an unknown key in the table raises `ValueError`.
- `scan --no-allowlist` empties the allowlist with `dataclasses.replace`.
- RR001 yields allowlisted matches with `allowlisted=True`. The engine counts and drops them, so reporters only see the count ("1 allowlisted" in the summary).

### RR003: generic secret (HIGH)
- `shannon_entropy(value) -> float`, in bits per character.
- Names containing `password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key`, followed by `=` or `:`. Quoted literals, or unquoted values per decision 6.
- Reported when the value has at least 16 characters and entropy of at least 3.5, and is not a placeholder or an RR001 key ID.
- Placeholder: contains `${`, `{{` or `%(`, is wrapped in `<…>`, starts with `$`, or contains `changeme`, `placeholder`, `example`, `redacted`, `dummy` or `xxxx` (ignoring case).
- Skips an `aws_secret_access_key` line paired with a key ID under RR001's window. A standalone one is still reported.

### Fixtures (`tests/fixtures/secrets/`, fake values only, each with a "FAKE" comment)
All secret-shaped strings live here, not inline in tests.
- `rr002_positive.txt`: one block each for RSA, EC, DSA, OPENSSH, ENCRYPTED, bare PKCS#8 and PGP, with made-up bodies, plus one header inside a JSON string.
- `rr002_negative.txt`: public key, RSA public key and certificate headers, a made-up `ssh-ed25519` public key, and prose mentioning "BEGIN PRIVATE KEY" without dashes.
- `rr001_positive.env`: AWS's documented example key ID and secret two lines apart, a made-up `ASIA` key, and two keys on one line.
- `rr001_negative.txt`: 19 and 21 characters, a leading word character, lowercase, characters outside base32, and an `AKIB` prefix.
- `rr001_far_secret.env`: key ID and secret 10 lines apart.
- `allowlist/.reporisk.toml` + `allowlist/keys.env`: the example key, allowlisted.
- `rr003_positive.txt`: made-up high-entropy values for each keyword in Python, YAML, `.env` and JSON styles. The standalone AWS secret must be made up too, since AWS's example secret contains `EXAMPLE` and counts as a placeholder.
- `rr003_negative.txt`: low entropy, too short (15 characters), each placeholder form, `token = get_token()`, a high-entropy value with no keyword, and an `access_key` holding a key ID.

### Tests (written before the code)
- **Walker:** default directories pruned at any depth and not listed; still pruned with user excludes; similar names and a file called `venv` are scanned.
- **Engine:** unreadable file and directory become warnings; binary and large files don't; `check` receives the config; allowlisted findings are counted and dropped.
- **Config:** allowlist empty by default, parsed, and rejects a non-list, a non-string, a malformed key ID and an unknown key.
- **CLI:** unreadable file exits 2 and still reports findings; example key exits 1 without config, 0 with the allowlist, 1 with `--no-allowlist`.
- **Reporters:** summary shows the allowlisted count.
- **RR002:** every key type, line and column, header-only snippet, JSON string case, negatives, registered as CRITICAL.
- **RR001:** `AKIA` and `ASIA`, redacted snippet and message, two keys on one line, nearby secret, secret outside the window, negatives, allowlisted flag, other keys still reported.
- **RR003 and helpers:** entropy known values, `redact` long and short, each keyword and syntax, 15 vs 16 characters, redacted snippet, negatives, paired secret skipped, standalone secret flagged.
- **All secret rules:** no raw value from the fixtures appears in the text report; the registry lists RR001–RR003.
- The `make_unreadable` fixture moves to `conftest.py`.

### Commit order
Each step: failing tests, then code, then `pytest` and `ruff check .`.
1. Default excluded directories
2. Unreadable files exit 2
3. `check(source, config)` (engine, `Rule`, conftest)
4. Redaction and line helpers
5. RR002
6. Allowlist config
7. RR001, with the allowlisted flag and count
8. `--no-allowlist` and the summary count
9. Entropy helper and RR003
10. No-raw-secret test and the CLAUDE.md status line

Note: GitHub secret scanning may flag the fake private-key headers in the RR002 fixture on push.

## Scope cut
Where this conflicts with earlier sections, this section wins.

### In v1
- **RR001:** the access key ID only, redacted. No nearby-secret pairing and no allowlist.
- **RR002:** done.
- **Terraform parsing.**
- **RR005** and **RR006.**
- **RRC001** correlation, triggered by RR001 + RR006.
- **Output:** text and JSON. `--format text|json` will be added with JSON output.
- **`--output`** is dropped. Use shell redirection instead.

### Later
- RR003, RR004, RR007 and RR008
- The allowlist and `--no-allowlist`
- Suppressions
- `--rules` and `--exclude`
- SARIF
- `--fail-on` (the threshold is fixed at HIGH)

## M3 detail
Approved plan for M3, limited to what RR005 and RR006 need. It follows the Scope cut.
Where it differs from the sections above, this section wins.

### Library
- **python-hcl2**, pinned to `python-hcl2>=8,<9` in `pyproject.toml`. Its output
  format changed between major versions. Notes from 8.2.0:
  - It keeps string quotes unless `strip_string_quotes=True` is set.
  - It wraps expressions in `${…}`.
  - It returns `jsonencode({...})` as one opaque string.
  - It never adds `__start_line__` to the output, though the parse tree has positions.
- Parse once: `parses_to_tree(text)` gives the tree and its line numbers, then
  `serialize(transform(tree, discard_comments=True), …)` gives the dict. Options:
  `strip_string_quotes=True`, `preserve_heredocs=False`, `explicit_blocks=False`,
  `with_comments=False`.
- No regex for HCL.

### Representation (`parsers/terraform.py`)
- `TerraformBlock(kind, type, name, line, body)` is a frozen dataclass, approved as a new
  class. There is one per top-level `resource` or `data` block. `kind` is `"resource"` or
  `"data"`. `body` is the hcl2 dict as returned. Other top-level blocks (`variable`,
  `locals`, `provider`, `module`) are ignored.
- `line` is the start line of the block header, read from the top-level `block` nodes of
  the tree and matched to the dict entries by position. Findings point at the block, and
  the message names which `ingress` or `statement` matched (for example "ingress #2").
- Nested blocks: `ingress { }` and `ingress = [{ }]` both come back as a list of dicts.
- Value helpers, through which rules read every value:
  - `is_unknown(v)`: True for a string containing `${`.
  - `literal_str(v)`: the string, or None if the value is unknown or not a string.
  - `literal_int(v)`: an int, or a string of digits converted to int (`"22"`, `"-1"`).
    None otherwise. A `bool` returns None, because `bool` is a subclass of `int`.
  - `literal_strs(v)`: the literal strings in a string or list, with unknown items
    dropped.
  - `nested_blocks(body, name)`: a list of dicts, or `[]` if the block is missing or
    unknown.
  - `policy_document(v)`: a dict from a JSON string, a heredoc, or `jsonencode({...})`.
    The `jsonencode` argument is parsed again with hcl2. Returns None if the value is
    unknown or won't parse.
- What M4 will read:
  - **RR005:** `aws_security_group` ingress blocks, `aws_security_group_rule` with
    `type = "ingress"`, and `aws_vpc_security_group_ingress_rule`.
  - **RR006:** the `policy` attribute of `aws_iam_policy`, `aws_iam_role_policy`,
    `aws_iam_user_policy` and `aws_iam_group_policy`, the `inline_policy` block of
    `aws_iam_role`, and `statement` blocks of `data "aws_iam_policy_document"`.
  - M3 itself stays generic.

### Unknown values
- **Nothing is resolved.** That covers `var.*`, `local.*`, references to other resources,
  function calls, `count`/`for_each` and `.tfvars` files. All of these are unknown and
  never raise a finding.
- **A `variable` default is not used.** So `[var.cidr]` with default `"0.0.0.0/0"` gives
  no finding. This is a known false negative.
- **A literal string that contains `${` is unknown.** So is a `${…}` value inside a
  decoded policy.
- **`policy = data.aws_iam_policy_document.x.json` is unknown.** The data block is scanned
  as its own block.
- **`dynamic "ingress"` blocks are not seen** as `ingress`.
- **`jsonencode(local.p)`, or a `jsonencode` argument that won't parse again,** is
  unknown and gives no warning.

### Parse errors and the engine
- `parse_terraform(text)` returns `(blocks, error)` and is wrapped in
  `functools.lru_cache(maxsize=32)`, keyed on the text, so each file is parsed once per
  scan.
- It catches any exception. `error` holds only the exception type, line and column, for
  example `UnexpectedToken at line 1, column 29`. Never `str(exc)`, which can quote a
  secret.
- Only `.tf` files are parsed. `.tf.json` is Later.
- For a `.tf` file the engine calls `parse_terraform` and adds one warning,
  `could not parse <path>: <error>`. Rules call the same function, get the cached result,
  and return nothing when there was an error.
- A malformed `.tf` file therefore makes the scan exit 2, like any other warning.

### Tests (`tests/test_parser_terraform.py`, written before the code)
Fixtures go in `tests/fixtures/terraform/`. Each starts with `# FAKE` and uses made-up
values only.

**Parsing and structure**
1. A resource and a data block become blocks with the right kind, type, name and line.
2. Several blocks of the same type each get the correct line.
3. Quotes are removed, numbers come back as `int` and booleans as `bool`.
4. A single `ingress {}`, several of them, and the `ingress = [{…}]` form all give a list
   of dicts through `nested_blocks`.
5. Comments don't appear in `body`.
6. `variable`, `locals`, `provider` and `module` blocks are ignored.
7. An empty `.tf` file gives no blocks and no error.

**Unknown values**
8. `var.x`, `"${var.x}"`, `local.x` and `aws_x.y.id` are unknown.
9. `literal_strs` keeps the literal items of a mixed list and returns `[]` for a fully
   unknown list.
10. `literal_int` handles `22`, `"22"`, `"-1"`, `true` (returns None) and `var.p`.
11. A variable whose default is `0.0.0.0/0` is still unknown (the documented false
    negative).
12. A `dynamic "ingress"` block is not returned by `nested_blocks(body, "ingress")`.

**Policy decoding**
13. A heredoc JSON policy decodes.
14. A quoted JSON string decodes.
15. `jsonencode({...})` decodes, including one with lists and nested objects.
16. `jsonencode(local.p)` and `data.….json` return None.
17. A broken JSON heredoc returns None and raises nothing.
18. A `${…}` value inside decoded JSON is unknown through the helpers.
19. `aws_iam_policy_document` `statement` blocks come back as a list.

**Errors and engine integration**
20. A syntax error returns an error message with its line and column, and no blocks.
21. The error message never contains file content: a fake key on the broken line must not
    appear in it.
22. A scan over a broken `.tf` gives exactly one warning, exits 2, and still reports
    other files' findings.
23. A `.tf` file is parsed once per scan even when two rules use it.
24. Files that aren't `.tf` are never parsed.

M4 adds a positive and a negative fixture each for RR005 and RR006.

### Commit order
Each step: failing tests, then code, then `pytest` and `ruff check .`.
1. Pin python-hcl2, then add `parse_terraform` and `TerraformBlock` with line numbers
   (tests 1–7).
2. Value helpers (tests 8–12).
3. `policy_document` (tests 13–19).
4. Parse errors and the single engine warning (tests 20–24), then update the CLAUDE.md
   status line.

### Not in M3
- Resolving variables, locals or modules.
- `.tf.json` files.
- Line numbers for nested blocks.
- Resource types used only by RR004, RR007 and RR008.
- The RR005 and RR006 rule logic and their fixtures, which are M4.

## M5 detail
Approved plan for M5. It follows the Scope cut. Where it differs from the sections
above, this section wins.

### Scope-cut resolutions
1. `--rules` is Later, so "correlation is suppressed when `--rules` excludes RR001"
   becomes an engine test: `scan()` with only RR006 produces no RRC001.
2. v1 RR006 reports only Action `*`, and a finding doesn't carry its actions as data.
   The explanation says "every action (`*`)" and doesn't parse RR006's message.
   Service wildcards will need RR006 to expose its actions.
3. "Either severity tier": v1 RR006 is always HIGH, so only HIGH is tested.
4. Only the text reporter is in M5. JSON is M6 and SARIF is Later.
5. "A small list of correlation definitions" is a tuple of functions, not a new class.

### Decisions
1. **Separate field.** `ScanResult` gains `correlated: tuple[Finding, ...] = ()`, filled
   by `make_scan_result` (sorted with `sort_findings`). RRC001 is not in `findings`, so
   the text report doesn't print it twice. `exit_code` also counts `correlated`.
2. **Tuple of functions.** `correlate.py` has `correlate(findings) -> tuple[Finding, ...]`,
   which runs each function in `CORRELATIONS = (_leaked_key_with_wildcard_iam,)`. Each
   takes every finding and returns a `Finding` or `None`. No new class.
3. **Remediation constant.** `RRC001_REMEDIATION` (4 strings) lives in `correlate.py`,
   looked up with `remediation_for(rule_id)`. RRC001 is not a `Rule` and isn't in the
   registry, because it doesn't check files.
4. **Errors become warnings.** If `correlate()` raises, the engine adds
   `correlation failed: <ExceptionType>` (type only, no message) and keeps the rule findings.

### Engine
- `engine.scan()` calls `correlate()` once, after the file loop and before
  `make_scan_result`. Only the rules passed to `scan()` produce findings, so filtering
  comes first with no extra code.
- The allowlist and suppressions (Later) must drop findings before `correlate()`, so a
  suppressed key can't trigger RRC001. A comment records this.

### The RRC001 finding
- Added alongside the RR001 and RR006 findings, which are still reported.
- One RRC001 per scan, however many keys and policies there are.
- Rule ID `RRC001`, title "Leaked AWS key + over-permissive IAM policy", CRITICAL.
- `risk_score = min(10, max(related risk scores) + 1)`, from a helper in `correlate.py`.
- Location: the first RR001 finding's location.
- `related`: every RR001 finding, then every RR006 finding, each sorted by path and line.
- Scope: the whole scan. The key and policy don't need to share a directory.
- `snippet = None`. The message contains no key material, not even redacted. Only locations:
  > An AWS access key is committed in `<file>:<line>`, and this repo defines an IAM policy
  > granting every action (`*`) on all resources (`<file>:<line>`). If the key belongs to an
  > identity with this policy, anyone with repo access may control those AWS resources.

  With several keys or policies it names the first of each and adds "(and N more)".
- Checklist: 1) Deactivate and delete the key in IAM, then rotate anything that depends
  on it. 2) Review CloudTrail for activity by that key ID since it was first committed.
  3) Scope the policy to specific actions and resource ARNs. 4) Purge the key from git
  history (for example with git filter-repo) and keep secrets in a secrets manager.

### Text report
- A "Correlated risks (N)" section with a bold red heading, printed before the severity
  groups. Each entry shows `path:line  RRC001  title  (risk 10)`, the explanation, a
  "Related:" list (`rule_id  path:line`) and a numbered "What to do:" checklist.
- All paths go through `escape_unprintable`.
- No section when nothing is correlated.
- The summary adds ", 1 correlated risk" (plural "risks") when there are any.

### Fixtures (`tests/fixtures/correlation/`, fake values only, each with a "FAKE" comment)
- `positive/keys.env`: AWS's documented example key ID (flagged, since the allowlist is Later).
- `positive/infra/iam.tf`: an Allow / `*` / `*` policy, in a subdirectory to show the
  scan-wide scope.
- `key_only/keys.env`.
- `policy_only/iam.tf`.
- `key_and_safe_policy/`: the key plus an `s3:GetObject` policy on a specific ARN.

### Tests (written before the code)
`tests/test_correlate.py` (findings built with `make_finding`, no files):
1. One RR001 + one RR006 → exactly one RRC001, CRITICAL, risk 10, correct title.
2. RR001 only, RR006 only, or no findings → none.
3. Other rules (RR002 + RR005, RR002 + RR006) → none.
4. Two RR001 + three RR006 → one RRC001 with all 5 in `related`, in order.
5. Location is the first RR001's location.
6. Explanation names the first key and policy `file:line`, and "(and N more)" when there are more.
7. Score helper: HIGH inputs → 8, CRITICAL → 10, capped at 10.
8. `snippet` is None, and the message has no `AKIA`/`ASIA` text.
9. `remediation_for("RRC001")` returns the 4 steps in order.

`tests/test_engine.py`:
10. `positive/` → RR001 and RR006 in `findings`, one RRC001 in `correlated`, none in `findings`.
11. `rules=(IAM_WILDCARD_RULE,)` on `positive/` → `correlated` is empty.
12. `key_only/`, `policy_only/`, `key_and_safe_policy/` → no correlated finding.
13. A raising correlation → a warning, and the rule findings are kept.

`tests/test_models.py`:
14. `exit_code` counts correlated findings.

`tests/test_reporters.py`:
15. "Correlated risks" appears before the CRITICAL group.
16. The section shows the explanation, the related list and the checklist numbered 1–4.
17. No section when nothing is correlated.
18. The summary includes "1 correlated risk".
19. The raw fixture key appears nowhere in the output (extends the no-raw-secret test).
20. An unprintable character in a related path is escaped.

`tests/test_cli.py`:
21. `reporisk scan tests/fixtures/correlation/positive` exits 1 and the output contains RRC001.

### Commit order
Each step: failing tests, then code, then `pytest` and `ruff check .`.
1. Fixtures, plus `correlate.py`: scoring, detection, explanation, checklist (tests 1–9).
2. `ScanResult.correlated`, `make_scan_result`, `exit_code` and the engine wiring (tests 10–14).
3. Text report section and summary (tests 15–20).
4. CLI test (test 21), then update the CLAUDE.md status line.

### Not in M5
- JSON `correlated_findings` (M6) and SARIF (Later).
- `--rules` filtering, the allowlist and suppressions (Later). Their effect on correlation
  is only recorded as a comment in the engine.
- RR006 service wildcards and actions stored as data on a finding.
- Correlation pairs other than RR001 + RR006.
- Limiting correlation to a directory or linking a key to a specific policy.
