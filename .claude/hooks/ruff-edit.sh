#!/usr/bin/env bash
# PostToolUse hook: format and lint the Python file that was just edited.

file=$(python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("tool_input", {}).get("file_path", ""))')

[[ "$file" == *.py && -f "$file" ]] || exit 0

ruff="$CLAUDE_PROJECT_DIR/.venv/bin/ruff"
[[ -x "$ruff" ]] || ruff=$(command -v ruff)
if [[ -z "$ruff" ]]; then
    echo "ruff-edit hook: ruff not found, $file was not checked" >&2
    exit 1
fi

# A format failure (syntax error) is reported by the check below.
"$ruff" format --quiet "$file" >/dev/null 2>&1

if ! output=$("$ruff" check "$file" 2>&1); then
    echo "$output" >&2
    exit 2
fi
exit 0
