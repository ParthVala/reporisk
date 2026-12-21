## Triage

| Finding | Summary | Decision |
|---|---|---|
| H1 | RR005/RR006 header snippets print bare secrets and private key bodies | Fix now |
| H2 | Block names are printed raw in messages and snippets | Fix now |
| H3 | Quadratic run time when many blocks share a line | Fix now |
| M1 | Config errors quote repository text on stderr | Fix now |
| M2 | A symlinked config file is followed outside the scan root | Fix now |
| L1 | One bad value stops a rule for the whole file | Fix now |
| M3 | A repository can hide a key and still exit 0 | Document in README as a known limit |
| L2 | A key ID next to `_` or a letter or digit is neither detected nor masked | Document in README as a known limit |
| L3 | Secrets in file and directory names are printed raw and not flagged | Document in README as a known limit |
| UTF-8 BOM | A `.tf` file starting with a BOM fails to parse | Document in README as a known limit |

# RepoRisk security review (branch `m7-agents`)

I found 3 High, 3 Medium and 3 Low issues. Raw secrets can reach both report formats, and a `.tf` file of under 1 MiB can stall the scan for minutes.

Run this first; every reproduction below uses it. All values are made up.

```sh
export PYTHONDONTWRITEBYTECODE=1
R=.venv/bin/reporisk
D=$(mktemp -d /tmp/reporisk-review.XXXXXX)
S=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
K=AKIAIOSFODNN7EXAMPLE
SG=$'  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}'
```

## High

### H1. RR005/RR006 header snippets print bare secrets and private key bodies
`src/reporisk/rules/terraform_aws.py:96-99` (used at `:115` and `:197`)

```sh
mkdir $D/h1; printf '/* %s */ resource "aws_security_group" "web" {\n%s\n' "$S" "$SG" > $D/h1/a.tf
$R scan $D/h1 --format text
mkdir $D/h1b; printf '/* -----BEGIN PRIVATE KEY----- MIIEFAKEBODY0000 -----END PRIVATE KEY----- */ resource "aws_security_group" "web" {\n%s\n' "$SG" > $D/h1b/a.tf
$R scan $D/h1b --format json
```
Observed:
- **Bare secret:** the text report shows `| /* wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY */ resource "aws_security_group" "web"`. A comment between the labels and `{` leaks the same way, and JSON prints it too.
- **Private key:** the RR002 snippet is correct, but the RR005 `snippet` in the same report contains the whole `-----BEGIN PRIVATE KEY----- MIIEFAKEBODY0000 -----END ...` line.

The cause is that `_header_snippet` returns everything on the line before `{`, and `_redact_line` only knows key IDs and `name = value` assignments.

Suggested fix: do not copy the source line. Build the snippet from the parsed block kind, type and a sanitised name.

### H2. Block names are printed raw in messages and snippets
`terraform_aws.py:79` and `:158`

```sh
mkdir $D/h2; printf 'resource "aws_security_group" "%s" {\n%s\n' "$S" "$SG" > $D/h2/a.tf
$R scan $D/h2 --format json
mkdir $D/h2b; printf 'resource "aws_security_group" "prod_%s" {\n%s\n' "$K" "$SG" > $D/h2b/a.tf
$R scan $D/h2b --format text
```
Observed:
- **Bare secret:** `"message": "Security group \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\" ingress #1 is open ..."`, with the same value in `snippet`. `data "aws_iam_policy_document"` names behave the same for RR006.
- **Key ID after `_`:** `Security group "prod_AKIAIOSFODNN7EXAMPLE"` is printed in full. RR001 does not fire either (see L2).

Suggested fix: redact names with a stricter routine than the one for lines. For example, mask any long secret-shaped token and any `AKIA`/`ASIA` run, with no `\b` requirement.

### H3. Quadratic run time when many blocks share a line
`terraform_aws.py:99`, `:115`, `:197`

```sh
mkdir $D/h3; python3 -I -c 'print(" ".join("resource \"aws_security_group\" \"a\" { ingress = [{protocol=\"-1\", cidr_blocks=[\"0.0.0.0/0\"]}] }" for i in range(4000)))' > $D/h3/a.tf
time $R scan $D/h3 --format json > /dev/null
```

| Blocks on one line | File size | Time |
|---|---|---|
| 500 | 46 KB | 3.4 s |
| 1000 | 93 KB | 12.4 s |
| 2000 | 186 KB | 48 s |
| 4000 | 372 KB | over 120 s (killed) |

Parsing 1000 blocks took 0.53 s, while RR005 alone took 11.6 s. The snippet is cached per block, so each block redacts the whole long line again. From the growth rate, a file near the 1 MiB limit would take many minutes (inferred).

Suggested fix: compute the snippet once per line number, or drop the source-line snippet as in H1, which fixes both.

## Medium

### M1. Config errors quote repository text, including secrets, on stderr
`src/reporisk/config.py:31`, `:47`, `:60`; printed by `cli.py:48`

```sh
mkdir $D/m1; printf '[tool.reporisk]\n%s = 1\n' "$K" > $D/m1/.reporisk.toml; $R scan $D/m1
mkdir $D/m1b; printf '["%s"]\n["%s"]\n' "$S" "$S" > $D/m1b/pyproject.toml; $R scan $D/m1b
mkdir $D/m1c; printf '"%s" = 1\n' "$S" > $D/m1c/.reporisk.toml; $R scan $D/m1c
```
Observed, all exit 2:
- `unknown key(s) in [tool.reporisk]: AKIAIOSFODNN7EXAMPLE`
- `Cannot declare ('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',) twice (at line 2, column 44)`
- `settings belong under [tool.reporisk], found: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`

Suggested fix: report only the file, error type and position, and do not echo key or table names.

### M2. A symlinked config file is followed outside the scan root
`config.py:25` and `:36`

```sh
mkdir $D/out $D/m2; printf '[registries.corp]\ntoken="x"\n[fake-private-section]\n' > $D/out/other.toml
ln -s $D/out/other.toml $D/m2/.reporisk.toml; $R scan $D/m2
```
Observed: `settings belong under [tool.reporisk], found: fake-private-section, registries`.

A hostile repository can point at a TOML file on the scanning machine and get its top-level names into CI logs. A symlinked `pyproject.toml` is also read. The walker skips symlinks, but the config loader does not.

Suggested fix: reject symlinked config files.

### M3. A repository can hide a key and still exit 0
`config.py:62`, `walker.py:70`, `:96`, `:102`

```sh
mkdir $D/m3; printf 'k=%s\n' "$K" > $D/m3/keys.env; printf '[tool.reporisk]\nexclude=["*"]\n' > $D/m3/.reporisk.toml
$R scan $D/m3; echo $?
```
Observed: `No findings. 0 files scanned.`, exit 0. Excluded files are not listed anywhere.

These variants also exit 0, but do list the file under "Skipped files":
- `max_file_size=1` in the repository's config.
- A key in a file over 1 MiB (tested with 1.1 MB).
- A NUL byte within the first 8 KiB.

Parts of this follow `PLAN.md` (large and binary files are ordinary skips). The risk is real if the tool gates untrusted pull requests.

Suggested fix: always report which config file was applied and how many paths it excluded. Consider an option to ignore the repository's config, and scan large text files in chunks.

## Low

### L1. One bad value stops a rule for the whole file
`src/reporisk/parsers/terraform.py:163` and `:113`

```sh
mkdir $D/l1; { printf 'resource "aws_iam_policy" "p" {\n policy = <<EOF\n{"Statement":'; head -c 200000 /dev/zero | tr '\0' '['; head -c 200000 /dev/zero | tr '\0' ']'; printf '}\nEOF\n}\nresource "aws_iam_policy" "q" {\n policy = <<EOF\n{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}\nEOF\n}\n'; } > $D/l1/a.tf
$R scan $D/l1
```
Observed: `rule RR006 failed on a.tf: RecursionError`, `No findings`, exit 2. The real wildcard policy `q` is lost, and so is any RRC001 that depended on it.

`from_port = "999...9"` (5000 digits) does the same to RR005 with `ValueError`. The exit code is 2, so the failure is not silent.

Suggested fix: catch `RecursionError` in `_json_value`, and treat over-long digit strings as unknown.

### L2. A key ID next to `_` or a letter or digit is neither detected nor masked
`rules/secrets.py:16`

```sh
mkdir $D/l2; printf 'aws_access_key_id_%s=1\nx=%s_1\n' "$K" "$K" > $D/l2/a; $R scan $D/l2
```
Observed: no findings, exit 0. This is the documented `\b` pattern working as written, so it is a design gap.

Suggested fix: use lookarounds that exclude only `[A-Z0-9]`.

### L3. Secrets in file and directory names are printed raw and not flagged
`walker.py:56`, `reporters/text.py:63`, `reporters/json.py:41`, `engine.py:32`

```sh
mkdir $D/l3; printf 'k=%s\n' "$K" > $D/l3/$K; $R scan $D/l3
```
Observed: `AKIAIOSFODNN7EXAMPLE:1  RR001 ...`, while the snippet is masked. The same names appear in JSON `location.path`, "Skipped files", `could not read` warnings and the RRC001 explanation (that last one is unconfirmed, from `correlate.py`).

This conflicts with "never output a raw secret". The fix is a trade-off, because users need the path: mask only key-ID-shaped parts of names.

## Checks run

| Check | Result |
|---|---|
| RR001 and RR002 snippets and messages, including several keys per line | No leak found |
| Parse errors, unreadable files, stderr | Only type, position and path. Config errors are the exception (M1) |
| Terminal escapes, newlines and bidi characters in names and content | Text output escapes them and JSON is ASCII-only. No findings |
| Symlinks inside the tree, path traversal | The walker skips symlinks. The config loader does not (M2) |
| Long lines, unbalanced quotes and brackets, nested `${...}`, unclosed heredocs and comments | No hang. Deep nesting gives a parse warning |
| Large policies | A flat `jsonencode` took 6.5 s at 224 KB and 28 s at 728 KB, slightly worse than linear. Not listed as a finding |
| Fixtures and tests | Only AWS example keys and obviously made-up values. Every fixture file contains "FAKE" |

**Other observation:** a `.tf` file starting with a UTF-8 BOM fails with `UnexpectedToken at line 1, column 1` (exit 2), so RR005 and RR006 skip it. Whether Terraform itself accepts a BOM is unconfirmed.

## Skipped
- **Python 3.11 to 3.14:** I only ran the tool end to end on the project's Python 3.15. A 3.13 attempt failed because the installed `regex` extension is built for 3.15.
- **`pytest` and `ruff`:** not run, since findings come from running the tool directly.
- **Dependency audit:** not done, because it needs network access.
- **Races:** files changing during a scan were not tested.

I changed no project files; `git status` still shows only `.claude/agents/` as untracked. My scratch files are in `/tmp/reporisk-review.uFkHV9`.
