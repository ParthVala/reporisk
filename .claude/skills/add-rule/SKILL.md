---
name: add-rule
description: Add a new detection rule to RepoRisk, test-first, with fake fixtures, redacted output and registry entry. Modelled on RR002.
disable-model-invocation: true
argument-hint: "[rule-id] [short-name]"
---

# Add a detection rule

Rule to add (ID and short name): $ARGUMENTS

If the ID or name is missing, ask. Use RR002 as the model: `src/reporisk/rules/secrets.py`,
`tests/test_rules_secrets.py`, `tests/fixtures/secrets/rr002_*.txt`.

1. **Read the spec.** Read the rule's row in PLAN.md and any detail section for it (later
   sections win). Give me a short plan and wait for my OK. Ask about anything unclear.
2. **Fixtures.** Add `rrNNN_positive.*` and `rrNNN_negative.*` under
   `tests/fixtures/{secrets,terraform}/`.
   - Fake values only, with a "FAKE" comment at the top.
   - Positive: every variant in the spec, plus awkward ones (inside a JSON string, two on
     one line). Give secret bodies a marker like `MadeUp` that tests can search for.
   - Negative: near misses that must not be reported.
3. **Tests first.** Cover line, column, message, snippet, severity and risk score, the
   negatives, registration, and a `scan` of the fixtures whose text output has no raw value.
   Keep secret-shaped strings in fixtures; if a test needs one, build it from parts.
   Run `pytest` and show me the new tests failing for the expected reason.
4. **Implement.** A `_check_...(source, config)` generator and a `Rule` record.
   - Secret rules use `_numbered_lines`; snippets go through `_redact_line`.
   - No raw secret in any snippet or message. Snippet the smallest safe match.
   - A new secret shape must also be masked by `_secret_spans`, so other rules'
     snippets don't leak it.
   - Terraform rules use `parsers/terraform.py`, literal values only.
5. **Register** the record in `rules/registry.py`.
6. **Long-line test.** Run the rule on a very long line (about 1 MB), including a
   near-match repeated many times, and assert it finishes within a generous time limit.
7. **Check.** Run `pytest`, `ruff check .` and `ruff format --check .`.
8. **Scan.** Run `COLUMNS=200 reporisk scan tests/fixtures/<dir>` (exit 1 is expected).
   Confirm the rule's findings appear and no raw fixture secret is in the output.
9. **Status.** Update the Status line in CLAUDE.md.
10. **Don't commit.** Summarise the changes and leave the diff for me to review.
