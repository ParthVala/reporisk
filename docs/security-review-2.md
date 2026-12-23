# RepoRisk security review 2: re-verification (branch `m7-agents`)

The `security-reviewer` subagent re-ran the review 1 reproductions for H1, H2, H3, M1, M2 and L1 at commit `9faa24d`, on Python 3.15. All six are fixed. It also found five new or remaining issues (N1 to N5) and confirmed the unquoted-number case. All values used were made up.

## Review 1 findings

| Finding | Severity | Summary | Result |
|---|---|---|---|
| H1 | High | RR005/RR006 header snippets print bare secrets and private key bodies | Fixed |
| H2 | High | Block names are printed raw in messages and snippets | Fixed for the listed cases; other shapes are in N4 |
| H3 | High | Quadratic run time when many blocks share a line | Fixed: 4000 blocks on one line take about 3.3 s (was over 120 s) |
| M1 | Medium | Config errors quote repository text on stderr | Fixed |
| M2 | Medium | A symlinked config file is followed outside the scan root | Fixed |
| L1 | Low | One bad value stops a rule for the whole file | Fixed for the listed cases; see N2 and N3 |

## New or remaining issues

| Finding | Severity | Description |
|---|---|---|
| N1 | Medium | Block names in output have no length limit, so a 194 KB file produced about 400 MB of JSON. |
| N2 | Low | A literal policy too deeply nested to decode is skipped with no warning, so a wildcard in it gives exit 0 (introduced by the L1 fix). |
| N3 | Low | A zero-padded port string longer than 20 characters is treated as unknown, with no warning (introduced by the L1 fix). |
| N4 | Low | Some secret shapes in block names are still printed, such as short passwords, UUID-style tokens and a key ID split by hyphens. |
| N5 | Low | Ordinary names such as `ApplicationLoadBalancer` are masked as `****`, so findings are harder to tell apart. |
| Unquoted number | Low | A number literal over 4300 digits makes the whole `.tf` file fail to parse (warning, exit 2). |

## Triage

| Finding | Summary | Decision |
|---|---|---|
| N1 | No length limit on block names in output | Accepted: documented in README known limits |
| N2 | Undecodable policy is skipped silently | Accepted: documented in README known limits |
| N3 | Zero-padded port is ignored | Accepted: documented in README known limits |
| N4 | Some secrets in block names are not masked | Document in README as a known limit |
| N5 | Ordinary block names are masked | Document in README as a known limit |
| Unquoted number | Over-long number literal skips the file | Document in README as a known limit |
| M3 | A repository can hide a key and still exit 0 | Document in README as a known limit |
| L2 | A key ID next to `_` or a letter or digit is neither detected nor masked | Document in README as a known limit |
| L3 | Secrets in file and directory names are printed raw and not flagged | Document in README as a known limit |
| UTF-8 BOM | A `.tf` file starting with a BOM fails to parse | Document in README as a known limit |

M3, L2, L3 and the BOM case come from [review 1](security-review-1.md) and were not re-run.
